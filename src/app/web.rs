use super::{
    jobs::{self, Jobs, Phase},
    lock_state, services, state,
};
use crate::{
    auth,
    domain::SUPPORTED_OWASP_CATEGORIES,
    llm::{self, Provider, Settings},
    report::Report,
    storage::Store,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, Semaphore};
use url::Url;

const SESSION_LIFETIME: Duration = Duration::from_secs(8 * 60 * 60);

struct Session {
    user: String,
    proof: String,
    expires: Instant,
}

struct App {
    store: Store,
    dir: PathBuf,
    host: String,
    origin: String,
    approved_origins: HashSet<String>,
    sessions: Mutex<HashMap<String, Session>>,
    login: Mutex<(Instant, u32)>,
    jobs: Arc<Jobs>,
    imports: Semaphore,
    profile_changes: Mutex<()>,
}

pub(super) async fn serve(port: u16) -> Result<()> {
    let dir = state();
    let _lock = lock_state(&dir)?;
    let store = Store::open(&dir.join("rustscope.sqlite")).await?;
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    let host = listener.local_addr()?.to_string();
    let origin = format!("http://{host}");
    let mut approved_origins = HashSet::new();
    for configured in std::env::var("RUSTSCOPE_WEB_PROVIDER_ORIGINS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let url = Url::parse(configured).context("Invalid approved web provider origin")?;
        let normalized = url.origin().ascii_serialization();
        ensure!(
            configured.trim_end_matches('/') == normalized && normalized != origin,
            "Use comma-separated provider origins distinct from the Web Application"
        );
        approved_origins.insert(normalized);
    }
    let app = Arc::new(App {
        store,
        dir,
        host,
        origin: origin.clone(),
        approved_origins,
        sessions: Mutex::new(HashMap::new()),
        login: Mutex::new((Instant::now(), 0)),
        jobs: Jobs::new(),
        imports: Semaphore::new(4),
        profile_changes: Mutex::new(()),
    });
    let router = Router::new()
        .route("/", get(|| async { Html(include_str!("web/index.html")) }))
        .route(
            "/app.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("web/app.css"),
                )
            }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("web/app.js"),
                )
            }),
        )
        .route_layer(tower_http::compression::CompressionLayer::new())
        .route("/api", post(api))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024 + 8192))
        .layer(axum::middleware::from_fn_with_state(app.clone(), protect))
        .with_state(app);
    println!("RustScope Web Application · {origin}");
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

async fn protect(
    State(app): State<Arc<App>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if request
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        != Some(app.host.as_str())
        || (request.method() == axum::http::Method::POST
            && request
                .headers()
                .get(header::ORIGIN)
                .and_then(|v| v.to_str().ok())
                != Some(app.origin.as_str()))
    {
        return error(StatusCode::FORBIDDEN, "Request origin is not allowed");
    }
    let mut response = next.run(request).await;
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'",
        ),
    ] {
        response
            .headers_mut()
            .insert(name, value.parse().expect("fixed header"));
    }
    response
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error":message}))).into_response()
}

fn session_id(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|cookie| cookie.trim().strip_prefix("rustscope_session="))
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Action {
    Login {
        user: String,
        password: String,
    },
    Logout,
    Dashboard,
    Create {
        project: String,
    },
    Project {
        project: String,
        #[serde(default)]
        offset: u32,
    },
    Rename {
        project: String,
        name: String,
    },
    Member {
        project: String,
        user: String,
        role: String,
    },
    RemoveMember {
        project: String,
        user: String,
    },
    Import {
        project: String,
        data: Value,
    },
    Report {
        project: String,
        report: String,
    },
    Profiles,
    SaveProfile {
        name: String,
        settings: Settings,
        key: Option<String>,
        edit: bool,
    },
    UseProfile {
        name: String,
    },
    RemoveProfile {
        name: String,
    },
    Models {
        name: String,
        #[serde(default)]
        test: bool,
    },
    Analyze {
        project: String,
        report: String,
        profile: String,
        model: Option<String>,
        destination: String,
        regenerate: bool,
        #[serde(default)]
        background: bool,
    },
    Job {
        id: String,
    },
    CancelJob {
        id: String,
    },
    Metrics,
}

async fn api(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: std::result::Result<Json<Action>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(action)) = body else {
        return error(
            StatusCode::BAD_REQUEST,
            "Invalid request or request body is too large",
        );
    };
    let session_id = session_id(&headers);
    if let Action::Login { user, password } = action {
        {
            let mut rate = app.login.lock().await;
            if rate.0.elapsed() > Duration::from_secs(60) {
                *rate = (Instant::now(), 0);
            }
            if rate.1 >= 12 {
                return error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many attempts. Try again in a minute.",
                );
            }
            rate.1 += 1;
        }
        let dir = app.dir.clone();
        let account = user.clone();
        if password.len() > 4096
            || !tokio::task::spawn_blocking(move || auth::authenticate(&dir, &account, &password))
                .await
                .unwrap_or(false)
        {
            return error(StatusCode::UNAUTHORIZED, "Invalid account or credential");
        }
        let token = format!("{}{}", auth::token(), auth::token());
        let proof = auth::token();
        let mut sessions = app.sessions.lock().await;
        sessions.retain(|_, session| session.expires > Instant::now());
        if let Some(previous) = session_id {
            sessions.remove(previous);
        }
        if sessions.len() >= 128 {
            return error(StatusCode::SERVICE_UNAVAILABLE, "Too many active sessions");
        }
        sessions.insert(
            token.clone(),
            Session {
                user,
                proof: proof.clone(),
                expires: Instant::now() + SESSION_LIFETIME,
            },
        );
        return (
            [(
                header::SET_COOKIE,
                format!(
                    "rustscope_session={token}; HttpOnly; SameSite=Strict; Path=/api; Max-Age=28800"
                ),
            )],
            Json(json!({"session_proof":proof})),
        )
            .into_response();
    }
    let user = {
        let sessions = app.sessions.lock().await;
        session_id
            .and_then(|id| sessions.get(id))
            // Cookies are shared across localhost ports. Require proof scoped to the app origin.
            .filter(|session| {
                session.expires > Instant::now()
                    && headers
                        .get("x-rustscope-session")
                        .and_then(|proof| proof.to_str().ok())
                        == Some(session.proof.as_str())
            })
            .map(|session| session.user.clone())
    };
    let Some(user) = user else {
        return error(StatusCode::UNAUTHORIZED, "Sign in to continue");
    };
    if matches!(action, Action::Logout) {
        if let Some(id) = session_id {
            app.sessions.lock().await.remove(id);
        }
        return (
            [(
                header::SET_COOKIE,
                "rustscope_session=; HttpOnly; SameSite=Strict; Path=/api; Max-Age=0",
            )],
            Json(json!({"ok":true})),
        )
            .into_response();
    }
    match perform(&app, &user, action).await {
        Ok(value) => Json(value).into_response(),
        Err(err) => {
            let message = err.to_string();
            let message = if err.downcast_ref::<sqlx::Error>().is_some() {
                "Requested data is unavailable"
            } else {
                &message
            };
            error(StatusCode::BAD_REQUEST, message)
        }
    }
}

fn approved(app: &App, settings: &Settings) -> Result<()> {
    let url = settings.validate()?;
    let origin = url.origin().ascii_serialization();
    let official = settings
        .provider
        .official_endpoint()
        .and_then(|base| Url::parse(base).ok())
        .is_some_and(|base| base.origin() == url.origin());
    let local_ollama = settings.provider == Provider::Ollama && origin == "http://127.0.0.1:11434";
    ensure!(
        origin != app.origin
            && (official || local_ollama || app.approved_origins.contains(&origin)),
        "Provider origin is not approved for web requests. Configure RUSTSCOPE_WEB_PROVIDER_ORIGINS before starting the server."
    );
    Ok(())
}

async fn perform(app: &App, user: &str, action: Action) -> Result<Value> {
    let store = &app.store;
    match action {
        Action::Login { .. } | Action::Logout => unreachable!(),
        Action::Dashboard => {
            let started = Instant::now();
            let projects = store.projects_with_roles(user).await?;
            let reports = store.report_count(user).await?;
            let profiles = store.profiles(user).await?;
            let recent = store.recent_analysis(user).await?;
            app.jobs.record_db(user, started.elapsed());
            return Ok(
                json!({"user":user,"projects":projects,"reports":reports,"profiles":profiles,
                "recent":recent,
                    "supported_categories":SUPPORTED_OWASP_CATEGORIES.map(|(id,title)| json!({"id":id,"title":title})),
                    "providers":Provider::ALL.map(|provider| json!({
                        "id":provider, "endpoint":Settings::defaults(provider, String::new()).endpoint
                    }))}),
            );
        }
        Action::Create { project } => services::create_project(store, user, &project).await?,
        Action::Project { project, offset } => {
            let started = Instant::now();
            let mut history = store
                .history_rows(user, &project, 101, i64::from(offset))
                .await?;
            let next = (history.len() > 100).then_some(u64::from(offset) + 100);
            history.truncate(100);
            app.jobs.record_db(user, started.elapsed());
            return Ok(json!({"history":history,"next":next,
                "members":if offset == 0 { store.members(user, &project).await? } else { Vec::new() }}));
        }
        Action::Rename { project, name } => store.rename_project(user, &project, &name).await?,
        Action::Member {
            project,
            user: member,
            role,
        } => {
            services::member(store, &app.dir, user, &project, &member, &role).await?;
        }
        Action::RemoveMember {
            project,
            user: member,
        } => store.remove_member(user, &project, &member).await?,
        Action::Import { project, data } => {
            let _permit = app
                .imports
                .try_acquire()
                .context("Too many imports are running")?;
            let report = tokio::task::spawn_blocking(move || Report::from_value(data)).await??;
            return Ok(
                json!({"report":format!("i:{}",store.save_import(user, &project, report).await?)}),
            );
        }
        Action::Report { project, report } => {
            return services::export(store, user, &project, &report).await;
        }
        Action::Profiles => return Ok(json!(store.profiles(user).await?)),
        Action::SaveProfile {
            name,
            settings,
            key,
            edit,
        } => {
            let _guard = app.profile_changes.lock().await;
            let current = if edit {
                store.connection(user, Some(&name)).await?
            } else {
                None
            };
            let key = key.filter(|key| !key.is_empty()).or_else(|| {
                current
                    .filter(|(saved, _)| {
                        saved.endpoint == settings.endpoint && saved.provider == settings.provider
                    })
                    .and_then(|(_, key)| key)
            });
            store
                .save_profile(user, &name, &settings, key.as_deref(), edit)
                .await?;
        }
        Action::UseProfile { name } => store.use_profile(user, &name).await?,
        Action::RemoveProfile { name } => {
            let _guard = app.profile_changes.lock().await;
            store.remove_profile(user, &name).await?;
        }
        Action::Models { name, test } => {
            let (settings, key) = store.configured(user, Some(&name), None).await?;
            approved(app, &settings)?;
            let models = llm::models(&settings, key.as_deref()).await?;
            if test {
                services::check_model(&settings, &models)?;
            }
            return Ok(json!({"models":models}));
        }
        Action::Job { id } => return Ok(json!(app.jobs.status(user, &id)?)),
        Action::CancelJob { id } => app.jobs.cancel(user, &id)?,
        Action::Metrics => {
            let memory = if cfg!(target_os = "linux") {
                tokio::fs::read_to_string("/proc/self/status")
                    .await
                    .ok()
                    .and_then(|status| {
                        status
                            .lines()
                            .find_map(|line| line.strip_prefix("VmHWM:"))
                            .and_then(|line| line.split_whitespace().next()?.parse::<u64>().ok())
                    })
            } else {
                None
            };
            let metrics = app.jobs.metrics(user);
            return Ok(
                json!({"analysis":metrics,"cache_hit_rate":metrics.cache_hit_rate(),"peak_rss_kib":memory}),
            );
        }
        Action::Analyze {
            project,
            report,
            profile,
            model,
            destination,
            regenerate,
            background,
        } => {
            store.owner(user, &project).await?;
            let (input, legacy) = services::analysis_input(store, user, &project, &report).await?;
            if !regenerate && legacy.is_some() {
                return services::export(store, user, &project, &report).await;
            }
            ensure!(
                (1..=50).contains(&input.in_scope_count()),
                "Analysis requires 1–50 eligible recorded findings in the current scope"
            );
            let (settings, key) = store
                .configured(user, Some(&profile), model.as_deref())
                .await?;
            approved(app, &settings)?;
            ensure!(
                destination == settings.endpoint,
                "Provider endpoint changed. Reload settings and confirm again."
            );
            let fingerprint = services::fingerprint(&input, &settings)?;
            let (id, mut updates) = app.jobs.start(
                store.clone(),
                user,
                jobs::Request {
                    project: project.clone(),
                    id: report.clone(),
                    report: input,
                    settings,
                    key,
                    regenerate,
                    fingerprint,
                },
            )?;
            if background {
                return Ok(json!({"job":id}));
            }
            let status = updates
                .wait_for(|status| status.phase.terminal())
                .await?
                .clone();
            ensure!(
                status.phase == Phase::Completed,
                "{}",
                status.error.as_deref().unwrap_or("Analysis cancelled")
            );
            return services::export(store, user, &project, &report).await;
        }
    }
    Ok(json!({"ok":true}))
}
