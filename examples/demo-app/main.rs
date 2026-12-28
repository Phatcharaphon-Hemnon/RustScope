use anyhow::{Result, bail, ensure};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use serde_json::{Value, json};
use sqlx::{Arguments, Execute, Sqlite, SqlitePool, sqlite::SqlitePoolOptions};
use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpListener;

const ORDER: &str = "Maya's order";
const VIEWER: &str = "Bearer demo-viewer";
const SESSION: &str = "demo_session=example; HttpOnly; SameSite=Lax; Max-Age=1800; Path=/";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Release {
    Before,
    After,
}

impl Release {
    fn id(self) -> &'static str {
        match self {
            Self::Before => "41",
            Self::After => "42",
        }
    }

    fn revision(self) -> String {
        format!("evidence-demo-{}", self.id())
    }

    fn hsts(self) -> &'static str {
        match self {
            Self::Before => "max-age=60",
            Self::After => "max-age=31536000",
        }
    }
}

#[derive(Clone)]
struct App {
    release: Release,
    orders: SqlitePool,
    audit: Arc<Mutex<Vec<Value>>>,
}

async fn home(State(app): State<App>) -> impl IntoResponse {
    (
        [
            ("strict-transport-security", app.release.hsts()),
            ("set-cookie", SESSION),
            ("x-rustscope-demo-build", app.release.id()),
        ],
        "RustScope evidence demo\n",
    )
}

fn viewer_allowed(role: &str) -> bool {
    role == "viewer"
}

fn viewer_request(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .is_some_and(|value| value == VIEWER)
}

struct Lookup {
    label: Option<String>,
    parameterized: bool,
}

async fn order_label(db: &SqlitePool, id: &str) -> Result<Lookup> {
    let query = sqlx::query("SELECT label FROM orders WHERE id = ?").bind(id);
    execute_lookup(db, query).await
}

async fn execute_lookup<'q>(
    db: &SqlitePool,
    mut query: impl Execute<'q, Sqlite>,
) -> Result<Lookup> {
    // Only this exact demo statement is reviewed. Execute the inspected SQL and arguments together.
    let sql = query.sql();
    let arguments = query.take_arguments().map_err(sqlx::Error::Encode)?;
    let parameterized = sql == "SELECT label FROM orders WHERE id = ?"
        && arguments.as_ref().is_some_and(|args| args.len() == 1);
    let label = sqlx::query_scalar_with(sql, arguments.unwrap_or_default())
        .fetch_optional(db)
        .await?;
    Ok(Lookup {
        label,
        parameterized,
    })
}

async fn orders(State(app): State<App>, headers: HeaderMap) -> impl IntoResponse {
    if !viewer_request(&headers) || !viewer_allowed("viewer") {
        return (StatusCode::FORBIDDEN, String::new());
    }
    match order_label(&app.orders, ORDER).await {
        Ok(Lookup {
            label: Some(label), ..
        }) => (StatusCode::OK, label),
        Ok(_) => (StatusCode::NOT_FOUND, String::new()),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, String::new()),
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock must be after epoch")
        .as_secs() as i64
}

async fn sign_in(State(app): State<App>, headers: HeaderMap) -> impl IntoResponse {
    if !viewer_request(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(Value::Null));
    }
    let correlation = format!("demo-signin-{}", app.release.id());
    if app.release == Release::After {
        app.audit.lock().expect("audit log").push(json!({
            "type": "sign_in",
            "correlation_id": correlation,
            "timestamp": now(),
            "outcome": "success"
        }));
    }
    (StatusCode::OK, Json(json!({"correlation_id": correlation})))
}

fn observation(release: Release, rule: &str, resource: &str, data: Value) -> Value {
    json!({
        "rule_id": rule,
        "resource": resource,
        "ref": format!("ci/{resource}-{}", release.id()),
        "revision": release.revision(),
        "build_id": release.id(),
        "complete": true,
        "data": data
    })
}

async fn collect(app: &App, addr: &str) -> Result<Value> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()?;
    let base = format!("http://{addr}");
    let access = async {
        let orders = client
            .get(format!("{base}/orders"))
            .header(header::AUTHORIZATION, VIEWER)
            .send()
            .await?;
        let guest = client.get(format!("{base}/orders")).send().await?;
        ensure!(
            guest.status() == StatusCode::FORBIDDEN,
            "Guest route assertion failed"
        );
        let viewer_status = orders.status();
        ensure!(
            matches!(viewer_status, StatusCode::OK | StatusCode::FORBIDDEN),
            "Unexpected order status {viewer_status}"
        );
        Ok(json!({
            "route": "/orders", "role": "viewer", "configured_allowed": viewer_allowed("viewer"),
            "ci_observed_allowed": viewer_status == StatusCode::OK
        }))
    };
    let lookup = async {
        let existing = order_label(&app.orders, ORDER).await?;
        let missing = order_label(&app.orders, "missing").await?;
        Ok(json!({
            "framework": "sqlx", "call_site": "examples/demo-app/main.rs#order_label",
            "parameterized": existing.parameterized && missing.parameterized,
            "ci_assertion_passed": existing.label.as_deref() == Some("Packed") && missing.label.is_none()
        }))
    };

    let audit = async {
        let start = now();
        let response: Value = serde_json::from_str(
            &client
                .post(format!("{base}/sign-in"))
                .header(header::AUTHORIZATION, VIEWER)
                .send()
                .await?
                .error_for_status()?
                .text()
                .await?,
        )?;
        let finish = now();
        Ok(json!({
            "test": {
                "correlation_id": response["correlation_id"],
                "timestamp": start,
                "completed": true
            },
            "audit": {
                "window_start": start,
                "window_end": finish,
                "complete": true,
                "events": app.audit.lock().expect("audit log").clone()
            }
        }))
    };
    let (access, lookup, audit) = tokio::join!(access, lookup, audit);
    let jobs: [(&str, &str, Result<Value>); 3] = [
        ("A01-01", "orders-viewer", access),
        ("A05-01", "order-lookup", lookup),
        ("A09-01", "orders-sign-in", audit),
    ];
    let observations: Vec<_> = jobs
        .into_iter()
        .filter_map(|(rule, resource, data)| match data {
            Ok(data) => Some(observation(app.release, rule, resource, data)),
            Err(_) => {
                eprintln!("Demo evidence job unavailable: {rule}/{resource}");
                None
            }
        })
        .collect();
    Ok(json!({
        "schema_version": 1,
        "project": "Orders demo",
        "environment": "loopback",
        "revision": app.release.revision(),
        "build_id": app.release.id(),
        "controls": [
            {"rule_id": "A01-01", "resource": "orders-viewer", "job": "verify-order-access",
             "expected": {"route": "/orders", "role": "viewer", "allowed": true}},
            {"rule_id": "A05-01", "resource": "order-lookup", "job": "verify-order-lookup",
             "expected": {"parameterized": true}},
            {"rule_id": "A09-01", "resource": "orders-sign-in", "job": "verify-signin-audit",
             "expected": {"outcome": "success"}}
        ],
        "observations": observations
    }))
}

async fn demo_orders() -> Result<SqlitePool> {
    let db = SqlitePoolOptions::new()
        .max_connections(1)
        .idle_timeout(None)
        .max_lifetime(None)
        .connect("sqlite::memory:")
        .await?;
    sqlx::query("CREATE TABLE orders (id TEXT PRIMARY KEY, label TEXT NOT NULL)")
        .execute(&db)
        .await?;
    sqlx::query("INSERT INTO orders (id, label) VALUES (?, ?)")
        .bind(ORDER)
        .bind("Packed")
        .execute(&db)
        .await?;
    Ok(db)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (release, bundle) = match args.as_slice() {
        [build, bundle] if build == "41" => (Release::Before, bundle),
        [build, bundle] if build == "42" => (Release::After, bundle),
        _ => bail!("Usage: demo-app 41|42 BUNDLE"),
    };
    let app = App {
        release,
        orders: demo_orders().await?,
        audit: Arc::default(),
    };
    let router = Router::new()
        .route("/", get(home))
        .route("/orders", get(orders))
        .route("/sign-in", post(sign_in))
        .with_state(app.clone());
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let address = listener.local_addr()?.to_string();
    let server = tokio::spawn(async move { axum::serve(listener, router).await });

    let evidence = collect(&app, &address).await?;
    std::fs::write(bundle, serde_json::to_vec_pretty(&evidence)?)?;
    println!("{address}");
    io::stdout().flush()?;
    server.await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lookup_binds_both_ids_and_returns_the_expected_labels() -> Result<()> {
        let db = demo_orders().await?;
        let existing = order_label(&db, ORDER).await?;
        let missing = order_label(&db, "missing").await?;
        assert!(existing.parameterized && missing.parameterized);
        assert_eq!(existing.label.as_deref(), Some("Packed"));
        assert_eq!(missing.label, None);
        Ok(())
    }

    #[tokio::test]
    async fn placeholder_without_argument_is_unproven() -> Result<()> {
        let db = demo_orders().await?;
        let query = sqlx::query("SELECT label FROM orders WHERE id = ?");
        let lookup = execute_lookup(&db, query).await?;
        assert!(!lookup.parameterized);
        assert_eq!(lookup.label, None);
        Ok(())
    }

    #[tokio::test]
    async fn matching_result_with_unrelated_binding_is_unproven() -> Result<()> {
        let db = demo_orders().await?;
        let query =
            sqlx::query("SELECT label FROM orders WHERE id = 'Maya''s order' AND ? IS NOT NULL")
                .bind(ORDER);
        let lookup = execute_lookup(&db, query).await?;
        assert!(!lookup.parameterized);
        assert_eq!(lookup.label.as_deref(), Some("Packed"));
        Ok(())
    }
}
