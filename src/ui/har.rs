use crate::{
    auth::Session,
    domain::{Rule, imported_header_rules},
    model::{HarEntry, HarSummary, HeaderReview, Project},
};
use askama::Template;

#[derive(Template)]
#[template(path = "har-import.html")]
struct Import<'a> {
    project: &'a Project,
    session: &'a Session,
    error: &'a str,
    empty: Option<(&'a HarSummary, &'a [HarEntry])>,
    same_origin: bool,
}

pub(crate) fn form(
    project: &Project,
    session: &Session,
    error: &str,
    empty: Option<(&HarSummary, &[HarEntry])>,
    same_origin: bool,
) -> anyhow::Result<String> {
    Ok(Import {
        project,
        session,
        error,
        empty,
        same_origin,
    }
    .render()?)
}

pub(crate) struct Pagination {
    pub page: usize,
    pub pages: usize,
    pub offset: usize,
}

#[derive(Template)]
#[template(path = "har-report.html")]
struct Report<'a> {
    project: &'a Project,
    session: &'a Session,
    report: &'a HeaderReview,
    summary: &'a HarSummary,
    entries: &'a [HarEntry],
    pagination: Pagination,
    rules: Vec<Rule>,
    preview: Option<&'a str>,
}

pub(crate) fn report(
    project: &Project,
    session: &Session,
    report: &HeaderReview,
    summary: &HarSummary,
    entries: &[HarEntry],
    pagination: Pagination,
    preview: Option<&str>,
) -> anyhow::Result<String> {
    Ok(Report {
        project,
        session,
        report,
        summary,
        entries,
        pagination,
        rules: imported_header_rules(),
        preview,
    }
    .render()?)
}

#[derive(Template)]
#[template(path = "browser-capture.html")]
struct Capture<'a> {
    project: &'a Project,
    session: &'a Session,
}

pub(crate) fn capture(project: &Project, session: &Session) -> anyhow::Result<String> {
    Ok(Capture { project, session }.render()?)
}
