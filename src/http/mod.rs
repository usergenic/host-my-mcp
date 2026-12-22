//! axum application: one Streamable HTTP MCP endpoint per configured server,
//! RFC 9728 metadata, health and status.

pub mod cors;
pub mod session_store;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    middleware::from_fn_with_state,
    response::{IntoResponse, Response},
    routing::get,
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use tokio_util::sync::CancellationToken;
use tower_http::trace::TraceLayer;

use crate::{
    auth::{
        AuthLayerState, JwksCache, ProtectedResourceMetadata, ServiceTokens, TokenValidator,
        metadata::metadata_url, require_auth,
    },
    backend::{Backend, BackendSpec, BackendStatus},
    bridge::{ServerContext, registry::SessionRegistry},
    config::{AuthMode, Config, Start},
    http::cors::OriginAllowlist,
    oauth::AuthorizationServer,
    policy::StaticPolicy,
};

/// Shared state for the non-MCP routes.
pub struct AppState {
    pub config: Config,
    pub servers: Vec<Arc<ServerContext>>,
    pub metadata: std::collections::HashMap<String, ProtectedResourceMetadata>,
}

pub struct App {
    pub router: Router,
    pub state: Arc<AppState>,
    /// Cancel to stop all MCP sessions and backends.
    pub cancel: CancellationToken,
}

impl App {
    pub fn backends(&self) -> Vec<Arc<Backend>> {
        self.state
            .servers
            .iter()
            .map(|s| s.shared_backend.clone())
            .collect()
    }

    pub fn shutdown(&self) {
        self.cancel.cancel();
        for b in self.backends() {
            b.shutdown();
        }
    }
}

/// Build the router and supervisors from configuration. Eager backends are
/// started here; a failing eager backend is logged, not fatal, so one broken
/// server cannot keep the others offline.
pub async fn build_app(config: Config) -> anyhow::Result<App> {
    let cancel = CancellationToken::new();
    // Validated in Config::parse; the same list drives rmcp's Origin check and CORS.
    let cors_allowlist = Arc::new(
        OriginAllowlist::parse(&config.listen.allowed_origins).map_err(anyhow::Error::msg)?,
    );
    if !cors_allowlist.is_empty() {
        tracing::info!(origins = ?config.listen.allowed_origins, "CORS enabled for listed browser origins");
    }
    let policy = StaticPolicy::from_config(&config);

    let mut authorization_server: Option<Arc<AuthorizationServer>> = None;
    let validator: Option<Arc<TokenValidator>> = match config.auth.mode() {
        AuthMode::Disabled => {
            tracing::warn!(
                "AUTHENTICATION IS DISABLED (auth.disabled: true); every request is anonymous"
            );
            None
        }
        AuthMode::BuiltIn => {
            let server = AuthorizationServer::build(&config, policy.clone()).await?;
            tracing::info!(
                issuer = %server.issuer,
                providers = ?config.auth.providers.keys().collect::<Vec<_>>(),
                "built-in OAuth 2.1 authorization server enabled"
            );
            let validator = TokenValidator::with_issuer(
                server.issuer.clone(),
                vec![server.algorithm()],
                &config.auth,
                server.key_source(),
            );
            authorization_server = Some(server);
            Some(Arc::new(validator))
        }
        AuthMode::External => {
            let jwks_uri = config
                .auth
                .jwks_uri()
                .ok_or_else(|| anyhow::anyhow!("cannot derive jwks_uri from issuer"))?;
            let cache = JwksCache::new(
                jwks_uri.clone(),
                Duration::from_secs(config.auth.jwks_min_refresh_secs),
                Duration::from_secs(config.auth.jwks_max_age_secs),
            );
            match cache.warm().await {
                Ok(n) => tracing::info!(%jwks_uri, keys = n, "loaded signing keys"),
                Err(e) => {
                    tracing::warn!(%jwks_uri, error = %e, "could not load signing keys at startup; will retry on first request (requests fail closed until then)")
                }
            }
            Some(Arc::new(TokenValidator::new(&config.auth, cache)?))
        }
    };

    let public_origin = config.public_origin();
    let public_host = config
        .public_url
        .host_str()
        .unwrap_or("localhost")
        .to_string();
    let mut allowed_hosts: Vec<String> = vec![
        public_host.clone(),
        format!(
            "{}:{}",
            public_host,
            config.public_url.port_or_known_default().unwrap_or(443)
        ),
        "localhost".into(),
        format!("localhost:{}", config.listen.port),
        "127.0.0.1".into(),
        format!("127.0.0.1:{}", config.listen.port),
        "::1".into(),
        format!("[::1]:{}", config.listen.port),
        config.listen.host.clone(),
        format!("{}:{}", config.listen.host, config.listen.port),
    ];
    allowed_hosts.extend(config.listen.allowed_hosts.iter().cloned());
    let disable_host_check = config.listen.allowed_hosts.iter().any(|h| h == "*");

    let mut router = Router::new();
    let mut servers = Vec::new();
    let mut metadata = std::collections::HashMap::new();

    // Static service tokens (auth.service_tokens) are shared across every mount;
    // per-mount access is still gated by each server's `allowed_users`.
    let service_tokens = Arc::new(ServiceTokens::from_config(&config.auth.service_tokens));

    for (name, server) in &config.servers {
        let spec = BackendSpec::from_config(name, server);
        let registry = SessionRegistry::new();
        let backend = Backend::new(spec, registry);
        if server.start == Start::Eager {
            match backend.info().await {
                Ok(i) => {
                    tracing::info!(server = %name, protocol = %i.protocol_version, "eager backend started")
                }
                Err(e) => {
                    tracing::error!(server = %name, error = %e, "eager backend failed to start; will retry lazily")
                }
            }
        }

        let ctx = Arc::new(ServerContext {
            name: name.clone(),
            config: server.clone(),
            policy: policy.clone(),
            auth_disabled: config.auth.disabled,
            log_arguments: config.logging.log_arguments,
            shared_backend: backend,
        });

        // Some clients (Gemini's custom MCP connector) fail on the empty-`data:`
        // SSE priming event, so it is disabled here and on the session manager.
        let mut http_cfg = StreamableHttpServerConfig::default()
            .with_cancellation_token(cancel.child_token())
            .with_sse_retry(None);
        http_cfg = if disable_host_check {
            http_cfg.disable_allowed_hosts()
        } else {
            http_cfg.with_allowed_hosts(allowed_hosts.clone())
        };
        if !config.listen.allowed_origins.is_empty() {
            http_cfg = http_cfg.with_allowed_origins(config.listen.allowed_origins.clone());
        }
        // Persist each session's `initialize` params so a client reconnecting
        // after a gateway restart is transparently restored instead of 404ing;
        // rmcp replays the handshake and re-bridges the backend. One file per
        // mount under the state dir.
        let session_file = config
            .auth
            .state_dir()
            .join(format!("sessions-{name}.json"));
        http_cfg.session_store = Some(Arc::new(session_store::FileSessionStore::open(
            session_file,
        )));

        let factory_ctx = ctx.clone();
        // rmcp idle-kills a session after 5 minutes of silence by default, which
        // is shorter than agent think-time; `session.keep_alive_secs` (default
        // 3600, reset on every message) raises it, and `0` disables the idle
        // timeout entirely.
        let mut session_manager = LocalSessionManager::default();
        // Request streams after `initialize` are primed by this separate setting
        // (modelcontextprotocol/rust-sdk#1492).
        session_manager.session_config.sse_retry = None;
        session_manager.session_config.keep_alive = match config.session.keep_alive_secs {
            0 => None,
            secs => Some(Duration::from_secs(secs)),
        };
        let service = StreamableHttpService::new(
            move || Ok(factory_ctx.new_handler()),
            Arc::new(session_manager),
            http_cfg,
        );

        let path = server.path().to_string();
        let md_url = metadata_url(&public_origin, &path);
        let auth_state = Arc::new(AuthLayerState {
            server: name.clone(),
            resource: server.resource().clone(),
            metadata_url: md_url,
            scopes: server.advertised_scopes(&config.auth).to_vec(),
            validator: validator.clone(),
            policy: policy.clone(),
            service_tokens: service_tokens.clone(),
        });

        let mount = Router::new()
            .nest_service(&path, service)
            .route_layer(from_fn_with_state(auth_state, require_auth));
        router = router.merge(mount);
        metadata.insert(
            path.clone(),
            ProtectedResourceMetadata::for_server(&config, name, server),
        );
        servers.push(ctx);
        tracing::info!(server = %name, path = %path, resource = %server.resource(), lifecycle = ?server.lifecycle, "mounted");
    }

    let state = Arc::new(AppState {
        config,
        servers,
        metadata,
    });
    let mut router = router
        .route(
            "/.well-known/oauth-protected-resource/{*path}",
            get(protected_resource_metadata),
        )
        .route("/healthz", get(|| async { "ok" }))
        .route("/status", get(status))
        .with_state(state.clone());
    if let Some(server) = &authorization_server {
        router = router.merge(server.router());
    }
    let router = router.layer(TraceLayer::new_for_http());
    // Outermost so preflights never reach the auth layer (browsers send no
    // Authorization on OPTIONS) and so 401/403/404 responses carry CORS headers.
    let router = if cors_allowlist.is_empty() {
        router
    } else {
        router.layer(from_fn_with_state(cors_allowlist, cors::cors))
    };

    Ok(App {
        router,
        state,
        cancel,
    })
}

async fn protected_resource_metadata(
    State(st): State<Arc<AppState>>,
    Path(path): Path<String>,
) -> Response {
    let key = format!("/{}", path.trim_end_matches('/'));
    match st.metadata.get(&key) {
        Some(md) => {
            let mut resp = Json(md.clone()).into_response();
            resp.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("public, max-age=300"),
            );
            resp
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "unknown resource"})),
        )
            .into_response(),
    }
}

#[derive(serde::Serialize)]
struct Status {
    version: &'static str,
    auth: &'static str,
    servers: Vec<ServerStatus>,
}

#[derive(serde::Serialize)]
struct ServerStatus {
    path: String,
    resource: String,
    lifecycle: crate::config::Lifecycle,
    backend: BackendStatus,
}

async fn status(State(st): State<Arc<AppState>>) -> Json<Status> {
    Json(Status {
        version: env!("CARGO_PKG_VERSION"),
        auth: match st.config.auth.mode() {
            AuthMode::Disabled => "disabled",
            AuthMode::External => "oauth",
            AuthMode::BuiltIn => "builtin",
        },
        servers: st
            .servers
            .iter()
            .map(|s| ServerStatus {
                path: s.config.path().to_string(),
                resource: s.config.resource().to_string(),
                lifecycle: s.config.lifecycle,
                backend: s.shared_backend.status(),
            })
            .collect(),
    })
}

/// Bind and serve until SIGINT/SIGTERM.
pub async fn serve(config: Config) -> anyhow::Result<()> {
    let addr: SocketAddr = format!("{}:{}", config.listen.host, config.listen.port).parse()?;
    let app = build_app(config).await?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, public_url = %app.state.config.public_origin(), "host-my-mcp listening");
    let shutdown_app = app.cancel.clone();
    let backends = app.backends();
    axum::serve(listener, app.router)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            tracing::info!("shutting down");
            shutdown_app.cancel();
            for b in backends {
                b.shutdown();
            }
        })
        .await?;
    // Give children a moment to exit cleanly.
    tokio::time::sleep(Duration::from_millis(200)).await;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
