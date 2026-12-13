use super::{Answer, Error, Fields, Shared, denied, field, har, mutation, owner, session};
use crate::{
    auth::{Session, now, token},
    model::{HarEntry, HarSummary, HeaderReview, Project},
    scope::parse_resource,
    ui, web,
};
use axum::{
    Form, Json,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
};
use uuid::Uuid;

const SECONDS: i64 = 300;
const MAX_ENTRIES: usize = 500;

#[derive(Default)]
pub(in crate::app) struct Captures(Mutex<HashMap<String, Capture>>);

struct Capture {
    project: String,
    login: String,
    credential: String,
    expires: i64,
    deadline: i64,
    same_origin: bool,
    preview: Option<Arc<(HeaderReview, Vec<HarEntry>)>>,
}

impl Captures {
    fn lock(&self) -> Answer<MutexGuard<'_, HashMap<String, Capture>>> {
        let mut captures = self
            .0
            .lock()
            .map_err(|_| Error(StatusCode::INTERNAL_SERVER_ERROR, "Capture unavailable"))?;
        let at = now();
        captures.retain(|_, capture| capture.expires > at);
        Ok(captures)
    }
}

impl Capture {
    fn belongs_to(&self, project: &str, session: &Session) -> bool {
        self.project == project && self.login == session.csrf
    }
}

#[derive(Deserialize)]
pub(in crate::app) struct Packet {
    csrf: String,
    #[serde(flatten)]
    action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Action {
    Begin {
        same_origin: bool,
    },
    Ping {
        id: String,
        credential: String,
    },
    Cancel {
        id: String,
        credential: String,
    },
    Finish {
        id: String,
        credential: String,
        entries: Vec<Record>,
        cause: Cause,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Cause {
    Stopped,
    TargetClosed,
    EntryLimit,
    ByteLimit,
    Expired,
    PermissionLost,
}

impl Cause {
    fn notice(&self) -> &'static str {
        match self {
            Self::Stopped => "",
            Self::TargetClosed => "Capture stopped because the target tab closed.",
            Self::EntryLimit => "Capture stopped at the 500-entry limit.",
            Self::ByteLimit => "Capture stopped at the 512 KiB evidence limit.",
            Self::Expired => "Capture stopped when the session expired.",
            Self::PermissionLost => {
                "Capture stopped because the browser revoked access to the project."
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Record {
    Response {
        url: String,
        method: String,
        status: i64,
        headers: Vec<har::Header>,
    },
    Failed {
        url: String,
    },
    Outside,
    Unavailable {
        url: String,
    },
}

#[derive(Serialize)]
struct Ticket {
    id: String,
    credential: String,
    target: String,
    seconds: i64,
}

fn expired() -> Error {
    Error(
        StatusCode::GONE,
        "The capture session ended. Start a new capture.",
    )
}

pub(in crate::app) async fn api(
    State(app): State<Shared>,
    Path(project_id): Path<String>,
    headers: HeaderMap,
    packet: Result<Json<Packet>, JsonRejection>,
) -> Answer<Response> {
    let session = session(&app, &headers)?;
    let project = owner(&app, &session, &project_id).await?;
    let Json(packet) =
        packet.map_err(|error| Error(error.status(), "Invalid capture submission"))?;
    if packet.csrf != session.csrf {
        return Err(denied());
    }
    let mut captures = app.captures.lock()?;
    let (id, credential) = match &packet.action {
        Action::Begin { same_origin } => {
            let target = parse_resource(&project.base)
                .map_err(|_| Error(StatusCode::BAD_REQUEST, "This project needs an HTTP(S) URL"))?;
            if captures.len() >= 32 {
                return Err(Error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many capture sessions are open",
                ));
            }
            let seconds = SECONDS.min(session.expires - now() - 30);
            if seconds <= 0 {
                return Err(expired());
            }
            let id = Uuid::new_v4().to_string();
            let credential = token();
            let deadline = now() + seconds;
            captures.insert(
                id.clone(),
                Capture {
                    project: project_id,
                    login: session.csrf,
                    credential: credential.clone(),
                    deadline,
                    expires: deadline + 30,
                    same_origin: *same_origin,
                    preview: None,
                },
            );
            return Ok(Json(Ticket {
                id,
                credential,
                target: target.to_string(),
                seconds,
            })
            .into_response());
        }
        Action::Ping { id, credential }
        | Action::Cancel { id, credential }
        | Action::Finish { id, credential, .. } => (id, credential),
    };
    let capture = captures.get_mut(id).ok_or_else(expired)?;
    if !capture.belongs_to(&project_id, &session) || &capture.credential != credential {
        return Err(denied());
    }
    match packet.action {
        Action::Begin { .. } => unreachable!(),
        Action::Ping { .. } => {
            if capture.preview.is_some() || capture.deadline <= now() {
                return Err(expired());
            }
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Action::Cancel { .. } => {
            captures.remove(id);
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Action::Finish { entries, cause, .. } => {
            if entries.len() > MAX_ENTRIES {
                return Err(Error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Capture exceeds 500 entries",
                ));
            }
            if capture.preview.is_none() {
                let report = assess(&project, capture.same_origin, entries, cause)?;
                capture.preview = Some(Arc::new(report));
                capture.expires = now() + 600;
            }
            Ok(StatusCode::NO_CONTENT.into_response())
        }
    }
}

fn assess(
    project: &Project,
    same_origin: bool,
    records: Vec<Record>,
    cause: Cause,
) -> Answer<(HeaderReview, Vec<HarEntry>)> {
    let base = parse_resource(&project.base).map_err(|_| expired())?;
    let options = Fields::new();
    let mut reviewed = 0;
    let mut failed = 0;
    let entries: Vec<_> = records
        .into_iter()
        .map(|record| {
            let entry = match record {
                Record::Response {
                    url,
                    method,
                    status,
                    headers,
                } => har::scoped_url(&url, &base, same_origin)
                    .and_then(|url| har::review_response(&url, method, status, &headers, &options)),
                Record::Failed { url } => {
                    har::scoped_url(&url, &base, same_origin).and_then(|_| {
                        failed += 1;
                        Err("Request failed before response headers arrived")
                    })
                }
                Record::Outside => Err(if same_origin {
                    "Outside the project origin"
                } else {
                    "Outside the exact project URL"
                }),
                Record::Unavailable { url } => har::scoped_url(&url, &base, same_origin)
                    .and(Err("The browser did not supply response headers")),
            };
            match entry {
                Ok(entry) => {
                    reviewed += 1;
                    entry
                }
                Err(reason) => HarEntry::Skipped(reason.into()),
            }
        })
        .collect();
    Ok((
        HeaderReview {
            target: web::redacted_location(&base),
            status: 0,
            assessed_at: now(),
            observations: Vec::new(),
            har: Some(HarSummary {
                total: entries.len(),
                reviewed,
                same_origin,
                browser: true,
                failed,
                notice: cause.notice().into(),
            }),
        },
        entries,
    ))
}

fn get_preview(
    app: &Shared,
    project: &str,
    session: &Session,
    id: &str,
) -> Answer<Arc<(HeaderReview, Vec<HarEntry>)>> {
    let captures = app.captures.lock()?;
    let capture = captures.get(id).ok_or_else(expired)?;
    if !capture.belongs_to(project, session) {
        return Err(denied());
    }
    capture.preview.clone().ok_or_else(expired)
}

pub(in crate::app) async fn preview(
    State(app): State<Shared>,
    Path((id, capture)): Path<(String, String)>,
    Query(query): Query<Fields>,
    headers: HeaderMap,
) -> Answer<Html<String>> {
    let session = session(&app, &headers)?;
    let project = owner(&app, &session, &id).await?;
    let preview = get_preview(&app, &id, &session, &capture)?;
    let (report, entries) = preview.as_ref();
    let summary = report.har.as_ref().ok_or_else(expired)?;
    let pages = summary.total.div_ceil(har::PAGE_SIZE).max(1);
    let page = field(&query, "page")
        .parse::<usize>()
        .unwrap_or(1)
        .clamp(1, pages);
    let offset = (page - 1) * har::PAGE_SIZE;
    let entries = &entries[offset..(offset + har::PAGE_SIZE).min(entries.len())];
    Ok(Html(ui::har::report(
        &project,
        &session,
        report,
        summary,
        entries,
        ui::har::Pagination {
            page,
            pages,
            offset,
        },
        Some(&capture),
    )?))
}

pub(in crate::app) async fn save(
    State(app): State<Shared>,
    Path((id, capture)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<Fields>,
) -> Answer<Redirect> {
    let session = mutation(&app, &headers, &form)?;
    owner(&app, &session, &id).await?;
    let saved = if let Some(saved) = app
        .store
        .saved_capture(&session.user, &id, &capture)
        .await?
    {
        saved
    } else {
        let preview = get_preview(&app, &id, &session, &capture)?;
        let (report, entries) = preview.as_ref();
        if !report
            .har
            .as_ref()
            .is_some_and(|summary| summary.reviewed > 0)
        {
            return Err(Error(
                StatusCode::BAD_REQUEST,
                "No recorded responses qualify for review",
            ));
        }
        app.store
            .save_header_review(&session.user, &id, report, entries, Some(&capture))
            .await?
    };
    Ok(Redirect::to(&format!("/p/{id}/evidence/{saved}")))
}
