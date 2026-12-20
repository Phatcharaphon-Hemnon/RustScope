use crate::{auth, evidence};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request},
    http::{Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{net::Ipv4Addr, process::Command, sync::Arc};

#[derive(Deserialize)]
struct Files {
    result: Option<Value>,
    baseline: Option<Value>,
}

fn evaluate(files: Files) -> Result<Value> {
    let Files { result, baseline } = files;
    ensure!(
        result.is_some() || baseline.is_none(),
        "Open a result before choosing a baseline"
    );
    let actions = result
        .as_ref()
        .map(evidence::next)
        .transpose()?
        .unwrap_or_else(|| json!([]));
    let diff = match (&baseline, &result) {
        (Some(before), Some(after)) => Some(evidence::diff(before, after)?),
        _ => None,
    };
    Ok(json!({"result":result,"baseline":baseline,"actions":actions,"diff":diff}))
}

async fn compare(Json(files): Json<Files>) -> Response {
    match tokio::task::spawn_blocking(move || evaluate(files)).await {
        Ok(Ok(view)) => Json(view).into_response(),
        Ok(Err(error)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":error.to_string()})),
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn open_browser(url: &str) -> std::io::Result<()> {
    #[cfg(windows)]
    let mut launcher = {
        let mut command = Command::new("rundll32.exe");
        command.arg("url.dll,FileProtocolHandler");
        command
    };
    #[cfg(target_os = "macos")]
    let mut launcher = Command::new("open");
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut launcher = Command::new("xdg-open");
    let mut child = launcher.arg(url).spawn()?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

pub(super) async fn serve(
    result: Option<Value>,
    baseline: Option<Value>,
    port: u16,
    open: bool,
) -> Result<()> {
    let data = Arc::new(serde_json::to_string(&evaluate(Files {
        result,
        baseline,
    })?)?);
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let host = listener.local_addr()?.to_string();
    let origin = format!("http://{host}");
    let session = format!("/{}", auth::token());
    let url = format!("{origin}{session}/");
    let router = Router::new()
        .route(&format!("{session}/"),get(|| async { Html(include_str!("viz.html")) }))
        .route(&format!("{session}/data"),get(move || async move {
            ([(header::CONTENT_TYPE,"application/json")],data.as_ref().clone())
        }))
        .route(&format!("{session}/evaluate"),post(compare))
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
        .layer(middleware::from_fn(move |request: Request, next: Next| {
            let allowed = request.headers().get(header::HOST).is_some_and(|h| h == host.as_str())
                && (request.method()!=Method::POST || request.headers().get(header::ORIGIN).is_some_and(|h| h==origin.as_str()));
            async move {
                if !allowed { return StatusCode::FORBIDDEN.into_response(); }
                let mut response = next.run(request).await;
                let headers = response.headers_mut();
                headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
                headers.insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
                headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
                headers.insert(header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'".parse().unwrap());
                response
            }
        }));
    println!("{url}");
    if open && let Err(error) = open_browser(&url) {
        eprintln!("Open the printed URL in your browser ({error}).");
    }
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
