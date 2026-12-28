use super::workbench;
use crate::auth;
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Request},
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

fn reply(result: Result<Value>) -> Response {
    match result {
        Ok(data) => Json(data).into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":error.to_string()})),
        )
            .into_response(),
    }
}

async fn compare(Json(files): Json<Files>) -> Response {
    let Some(result) = files.result else {
        return reply(Err(anyhow::anyhow!("Choose an evaluated result")));
    };
    match tokio::task::spawn_blocking(move || workbench::evaluate_saved(result, files.baseline))
        .await
    {
        Ok(view) => reply(view),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn action(Json(input): Json<Value>) -> Response {
    reply(workbench::action(input).await)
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
    ensure!(
        result.is_some() || baseline.is_none(),
        "Select a result before the baseline"
    );
    let data = result
        .map(|r| workbench::evaluate_saved(r, baseline))
        .transpose()?
        .map(Arc::new);
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let host = listener.local_addr()?.to_string();
    let origin = format!("http://{host}");
    let session = format!("/{}", auth::token());
    let url = format!("{origin}{session}/");
    let router = Router::new()
        .route(&format!("{session}/"),get(|| async { Html(include_str!("viz.html").replace("/* VIZ_PAGES */", include_str!("viz-pages.js"))) }))
        .route(&format!("{session}/workbench.js"),get(|| async {
            ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                include_bytes!("../../ui/dist/workbench.js").as_slice())
        }))
        .route(&format!("{session}/workbench.css"),get(|| async {
            ([(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                include_bytes!("../../ui/dist/workbench.css").as_slice())
        }))
        .route(&format!("{session}/public-sans.woff2"),get(|| async {
            ([(header::CONTENT_TYPE, "font/woff2")], include_bytes!("fonts/public-sans.woff2").as_slice())
        }))
        .route(&format!("{session}/OFL.txt"),get(|| async { include_str!("fonts/OFL.txt") }))
        .route(&format!("{session}/data"),get(move || async move {
            match data{
                Some(view)=>Json((*view).clone()).into_response(),
                None=>reply(workbench::view(None,0).await),
            }
        }))
        .route(&format!("{session}/action"),post(action))
        .route(&format!("{session}/evaluate"),post(compare))
        .route(&format!("{session}/history/{{id}}"),get(|Path(id):Path<String>| async move {
            reply(workbench::view(Some(&id),0).await)
        }))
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
                headers.insert(header::CONTENT_SECURITY_POLICY, "default-src 'none'; font-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'".parse().unwrap());
                response
            }
        }));
    let router = router.merge(super::web::router(listener.local_addr()?.to_string()).await?);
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
