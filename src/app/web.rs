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
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    collections::{HashMap, HashSet},
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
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

pub(super) async fn router(host: String) -> Result<Router> {
    let dir = state();
    let store = {
        let _lock = lock_state(&dir)?;
        Store::open(&dir.join("rustscope.sqlite")).await?
    };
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
    Ok(Router::new()
        .route(
            "/projects",
            get(|| async { Html(include_str!("web/index.html")) }),
        )
        .route(
            "/app.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    concat!(
                        include_str!("../../ui/src/tokens.css"),
                        "\n",
                        include_str!("web/app.css")
                    ),
                )
            }),
        )
        .route(
            "/public-sans.woff2",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "font/woff2")],
                    include_bytes!("fonts/public-sans.woff2").as_slice(),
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
        .route("/api/cli", post(probe))
        .route("/api/cli-command", post(cli_api))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024 + 8192))
        .layer(axum::middleware::from_fn_with_state(app.clone(), protect))
        .with_state(app))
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
            "default-src 'none'; style-src 'self'; script-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'self'; form-action 'none'; base-uri 'none'",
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
        profile: Option<String>,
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
    Jobs,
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
        if let Some(response) = login_error(&app, user.clone(), password).await {
            return response;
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
    perform_response(&app, &user, action).await
}

async fn login_error(app: &App, user: String, password: String) -> Option<Response> {
    let window = {
        let mut rate = app.login.lock().await;
        if rate.0.elapsed() > Duration::from_secs(60) {
            *rate = (Instant::now(), 0);
        }
        if rate.1 >= 12 {
            return Some(error(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many attempts. Try again in a minute.",
            ));
        }
        rate.1 += 1;
        rate.0
    };
    let dir = app.dir.clone();
    if password.len() > 256
        || !tokio::task::spawn_blocking(move || auth::authenticate(&dir, &user, &password))
            .await
            .unwrap_or(false)
    {
        return Some(error(
            StatusCode::UNAUTHORIZED,
            "Invalid account or credential",
        ));
    }
    let mut rate = app.login.lock().await;
    if rate.0 == window {
        rate.1 -= 1;
    }
    None
}

#[derive(Deserialize, Serialize)]
struct Ticket {
    origin: String,
    issued_at: i64,
    proof: String,
}

#[derive(Deserialize)]
struct TicketId {
    id: String,
}

#[derive(Deserialize)]
struct CliCommand {
    user: String,
    password: String,
    command: Action,
}

struct PendingTicket(PathBuf);

impl Drop for PendingTicket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn tickets(dir: &Path) -> PathBuf {
    dir.join("cli-tickets")
}

// Check that the loopback listener can read this state directory before sending credentials.
pub(super) async fn command(
    dir: &Path,
    user: &str,
    password: &str,
    port: u16,
    action: Value,
) -> Result<Value> {
    let origin = format!("http://127.0.0.1:{port}");
    let ticket = Ticket {
        origin: origin.clone(),
        issued_at: auth::now(),
        proof: auth::token(),
    };
    let dir = tickets(dir);
    auth::state_dir(&dir)?;
    let id = auth::token();
    let path = dir.join(&id);
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&path)?;
    let pending = PendingTicket(path);
    file.write_all(&serde_json::to_vec(&ticket)?)?;
    drop(file);

    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?;
    let response = client
        .post(format!("{origin}/api/cli"))
        .header(header::ORIGIN, &origin)
        .header(header::CONTENT_TYPE, "application/json")
        .body(json!({"id":id}).to_string())
        .send()
        .await
        .with_context(|| format!("Start rustscope viz --port {port} with the same state"))?;
    let response = response_value(response).await.ok();
    ensure!(
        response.as_ref().and_then(|value| value["proof"].as_str()) == Some(ticket.proof.as_str())
            && !pending.0.try_exists()?,
        "The workbench at {origin} uses a different state"
    );
    let response = client
        .post(format!("{origin}/api/cli-command"))
        .header(header::ORIGIN, &origin)
        .header(header::CONTENT_TYPE, "application/json")
        .body(json!({"user":user,"password":password,"command":action}).to_string())
        .send()
        .await
        .context("Could not reach the workbench")?;
    response_value(response).await
}

async fn response_value(response: reqwest::Response) -> Result<Value> {
    let status = response.status();
    let value: Value = serde_json::from_slice(&response.bytes().await?)?;
    ensure!(
        status.is_success(),
        "{}",
        value["error"]
            .as_str()
            .unwrap_or("Workbench request failed")
    );
    Ok(value)
}

async fn probe(State(app): State<Arc<App>>, Json(request): Json<TicketId>) -> Response {
    let unauthorized = || error(StatusCode::UNAUTHORIZED, "Invalid or expired CLI request");
    if request.id.len() != 32
        || !request.id.bytes().all(|byte| byte.is_ascii_hexdigit())
        || request.id != request.id.to_ascii_lowercase()
    {
        return unauthorized();
    }
    let path = tickets(&app.dir).join(request.id);
    let Ok(raw) = tokio::fs::read(&path).await else {
        return unauthorized();
    };
    let Ok(ticket) = serde_json::from_slice::<Ticket>(&raw) else {
        return unauthorized();
    };
    if ticket.origin != app.origin || tokio::fs::remove_file(path).await.is_err() {
        return unauthorized();
    }
    if !(0..=30).contains(&auth::now().saturating_sub(ticket.issued_at)) {
        return unauthorized();
    }
    Json(json!({"proof":ticket.proof})).into_response()
}

async fn cli_api(State(app): State<Arc<App>>, Json(request): Json<CliCommand>) -> Response {
    if !matches!(
        request.command,
        Action::Analyze {
            background: true,
            ..
        } | Action::Job { .. }
            | Action::CancelJob { .. }
            | Action::Jobs
            | Action::Metrics
    ) {
        return error(StatusCode::BAD_REQUEST, "Invalid CLI command");
    }
    if let Some(response) = login_error(&app, request.user.clone(), request.password).await {
        return response;
    }
    perform_response(&app, &request.user, request.command).await
}

async fn perform_response(app: &App, user: &str, action: Action) -> Response {
    match perform(app, user, action).await {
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
        Action::Jobs => return Ok(json!(app.jobs.list(user))),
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
                .configured(user, profile.as_deref(), model.as_deref())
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
