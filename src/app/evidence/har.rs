use super::{Answer, Error, Fields, Shared, denied, evaluate, owner, session};
use crate::{
    auth::{Session, now},
    model::{HarEntry, HarSummary, HeaderReview, Project},
    scope::parse_resource,
    ui, web,
};
use axum::{
    extract::{Multipart, Path, State, multipart::MultipartError},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::{Deserialize, Deserializer, de};
use std::fmt;
use url::Url;

const MAX_FILE: usize = 8 * 1024 * 1024;
pub(in crate::app) const MAX_REQUEST: usize = MAX_FILE + 16 * 1024;
const MAX_ENTRIES: usize = 1_000;
pub(super) const PAGE_SIZE: usize = 20;
const TOO_LARGE: &str = "The submitted evidence exceeds 8 MiB";
const TOO_MANY: &str = "The HAR recording exceeds the limit of 1,000 entries";

#[derive(Deserialize)]
struct Archive {
    log: Log,
}

#[derive(Deserialize)]
struct Log {
    #[serde(deserialize_with = "bounded_entries")]
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    request: Option<Request>,
    response: Option<RecordedResponse>,
}

#[derive(Deserialize)]
struct Request {
    url: Option<String>,
    method: Option<String>,
}

#[derive(Deserialize)]
struct RecordedResponse {
    status: Option<i64>,
    headers: Option<Vec<Header>>,
}

#[derive(Deserialize)]
pub(super) struct Header {
    pub(super) name: String,
    pub(super) value: String,
}

fn bounded_entries<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<Entry>, D::Error> {
    struct Entries;
    struct ExcessEntry;

    impl<'de> Deserialize<'de> for ExcessEntry {
        fn deserialize<D: Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
            Err(de::Error::custom(TOO_MANY))
        }
    }

    impl<'de> de::Visitor<'de> for Entries {
        type Value = Vec<Entry>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an array of HAR entries")
        }

        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut entries = Vec::new();
            while entries.len() < MAX_ENTRIES {
                let Some(entry) = seq.next_element()? else {
                    return Ok(entries);
                };
                entries.push(entry);
            }
            // Reject as soon as another element begins.
            seq.next_element::<ExcessEntry>()?;
            Ok(entries)
        }
    }

    input.deserialize_seq(Entries)
}

pub(super) fn scoped_url(
    raw_url: &str,
    project: &Url,
    same_origin: bool,
) -> Result<Url, &'static str> {
    let url = Url::parse(raw_url)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https") && url.host().is_some())
        .ok_or("Invalid recorded HTTP(S) URL")?;
    if same_origin {
        if url.origin() != project.origin() {
            return Err("Outside the project origin");
        }
    } else if parse_resource(raw_url).as_ref() != Ok(project) {
        return Err("Outside the exact project URL");
    }
    Ok(url)
}

fn review_entry(
    entry: Entry,
    project: &Url,
    same_origin: bool,
    options: &Fields,
) -> Result<HarEntry, &'static str> {
    let request = entry.request.ok_or("Missing recorded request")?;
    let raw_url = request.url.ok_or("Missing recorded URL")?;
    let url = scoped_url(&raw_url, project, same_origin)?;
    let response = entry.response.ok_or("Missing recorded response")?;
    let headers = response
        .headers
        .ok_or("Missing recorded response headers")?;
    review_response(
        &url,
        request.method.unwrap_or_default(),
        response.status.unwrap_or_default(),
        &headers,
        options,
    )
}

pub(super) fn review_response(
    url: &Url,
    method: String,
    status: i64,
    headers: &[Header],
    options: &Fields,
) -> Result<HarEntry, &'static str> {
    if method.len() > 32 || !super::checks::token(&method) {
        return Err("Missing or invalid recorded HTTP method");
    }
    if !(100..=599).contains(&status) {
        return Err("No recorded HTTP status from 100 to 599");
    }
    let status = status as u16;
    if headers
        .iter()
        .map(|h| h.name.len() + h.value.len() + 2)
        .sum::<usize>()
        > super::MAX_HEADERS
    {
        return Err("Recorded response headers exceed 16 KiB");
    }
    let pairs = headers
        .iter()
        .map(|h| Ok((h.name.as_str(), h.value.as_str())));
    let review = evaluate(url, status, pairs, options, true)?;
    Ok(HarEntry::Reviewed {
        method,
        status,
        target: review.target,
        observations: review.observations,
    })
}

fn assess(
    project_url: &str,
    file: &[u8],
    same_origin: bool,
) -> Result<(HeaderReview, Vec<HarEntry>), &'static str> {
    let project =
        parse_resource(project_url).map_err(|_| "This project’s stored URL is invalid")?;
    let file = file.strip_prefix(b"\xef\xbb\xbf").unwrap_or(file);
    // Serde skips fields such as postData and content without decoding them into values.
    let archive: Archive = serde_json::from_slice(file).map_err(|error| {
        if error.to_string().starts_with(TOO_MANY) {
            TOO_MANY
        } else {
            "Malformed HAR"
        }
    })?;
    let options = Fields::from([("complete".into(), "on".into())]);
    let mut reviewed = 0;
    let entries: Vec<_> = archive
        .log
        .entries
        .into_iter()
        .map(
            |entry| match review_entry(entry, &project, same_origin, &options) {
                Ok(result) => {
                    reviewed += 1;
                    result
                }
                Err(reason) => HarEntry::Skipped(reason.into()),
            },
        )
        .collect();
    let report = HeaderReview {
        target: web::redacted_location(&project),
        status: 0,
        assessed_at: now(),
        observations: Vec::new(),
        har: Some(HarSummary {
            total: entries.len(),
            reviewed,
            same_origin,
            browser: false,
            failed: 0,
            notice: String::new(),
        }),
    };
    Ok((report, entries))
}

fn multipart_error(error: MultipartError) -> Error {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return Error(StatusCode::PAYLOAD_TOO_LARGE, TOO_LARGE);
    }
    Error(StatusCode::BAD_REQUEST, "Invalid HAR upload form")
}

pub(in crate::app) async fn import(
    State(app): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
    upload: Result<Multipart, axum::extract::multipart::MultipartRejection>,
) -> Answer<Response> {
    let session = session(&app, &headers)?;
    let project = owner(&app, &session, &id).await?;
    let mut upload =
        upload.map_err(|_| Error(StatusCode::BAD_REQUEST, "Invalid HAR upload form"))?;
    let mut csrf = None;
    let mut file = None;
    let mut same_origin = false;
    while let Some(mut part) = upload.next_field().await.map_err(multipart_error)? {
        match part.name() {
            Some("csrf") if csrf.is_none() => {
                csrf = Some(part.text().await.map_err(multipart_error)?)
            }
            Some("same_origin") => {
                same_origin = part.text().await.map_err(multipart_error)? == "on"
            }
            Some("har") if file.is_none() => {
                let mut bytes = Vec::new();
                while let Some(chunk) = part.chunk().await.map_err(multipart_error)? {
                    if bytes.len() + chunk.len() > MAX_FILE {
                        return Err(Error(StatusCode::PAYLOAD_TOO_LARGE, TOO_LARGE));
                    }
                    bytes.extend_from_slice(&chunk);
                }
                file = Some(bytes);
            }
            _ => return Err(Error(StatusCode::BAD_REQUEST, "Invalid HAR upload form")),
        }
    }
    if csrf.as_deref() != Some(&session.csrf) {
        return Err(denied());
    }
    let file = file
        .filter(|file| !file.is_empty())
        .ok_or(Error(StatusCode::BAD_REQUEST, "No evidence was submitted"))?;
    let base = project.base.clone();
    let assessment = tokio::task::spawn_blocking(move || assess(&base, &file, same_origin))
        .await
        .map_err(anyhow::Error::from)?;
    let (report, entries) = match assessment {
        Ok(result) => result,
        Err(error) => {
            return Ok((
                StatusCode::BAD_REQUEST,
                Html(ui::har::form(&project, &session, error, None, same_origin)?),
            )
                .into_response());
        }
    };
    if let Some(summary) = &report.har
        && summary.reviewed == 0
    {
        return Ok((
            StatusCode::BAD_REQUEST,
            Html(ui::har::form(
                &project,
                &session,
                "No recorded responses qualify for review",
                Some((summary, &entries)),
                same_origin,
            )?),
        )
            .into_response());
    }
    let review = app
        .store
        .save_header_review(&session.user, &id, &report, &entries, None)
        .await?;
    Ok(Redirect::to(&format!("/p/{id}/evidence/{review}")).into_response())
}

pub(super) async fn report_page(
    app: &Shared,
    project: &Project,
    session: &Session,
    review: i64,
    report: &HeaderReview,
    summary: &HarSummary,
    page: usize,
) -> Answer<Html<String>> {
    let pages = summary.total.div_ceil(PAGE_SIZE);
    let page = page.clamp(1, pages);
    let offset = (page - 1) * PAGE_SIZE;
    let entries = app.store.har_entries(review, offset, PAGE_SIZE).await?;
    Ok(Html(ui::har::report(
        project,
        session,
        report,
        summary,
        &entries,
        ui::har::Pagination {
            page,
            pages,
            offset,
        },
        None,
    )?))
}

#[cfg(test)]
mod benchmarks {
    use super::*;
    use std::{hint::black_box, time::Instant};

    #[test]
    #[ignore = "run explicitly to measure HAR deserialization"]
    fn deserialize_large_body() {
        let fixture = include_str!("../../../fixtures/har/capture.har");
        let large = fixture.replace("HAR_SECRET_RESPONSE_BODY", &"x".repeat(6 * 1024 * 1024));
        for data in [fixture, &large] {
            let mut samples = [0.0; 11];
            for sample in &mut samples {
                let start = Instant::now();
                let archive: Archive = serde_json::from_slice(black_box(data.as_bytes())).unwrap();
                *sample = start.elapsed().as_secs_f64() * 1000.0;
                assert_eq!(archive.log.entries.len(), 6);
            }
            samples.sort_by(f64::total_cmp);
            println!(
                "{} bytes: {:.3} ms median deserialization",
                data.len(),
                samples[5]
            );
        }
    }
}
