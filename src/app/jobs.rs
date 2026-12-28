use crate::{
    auth,
    llm::{self, Settings},
    report::Report,
    storage::Store,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, watch};

const ACTIVE_LIMIT: usize = 24;
const HISTORY_LIMIT: usize = 128;
const CONCURRENT: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    Pending,
    Running,
    Completed,
    Failed,
    Cancelled,
}

impl Phase {
    pub fn terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

#[derive(Clone, Serialize)]
pub(super) struct Status {
    pub phase: Phase,
    pub received_bytes: usize,
    pub duration_ms: u64,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub(super) struct JobSummary {
    id: String,
    project: String,
    report: String,
    #[serde(flatten)]
    status: Status,
}

struct Entry {
    user: String,
    fingerprint: String,
    project: String,
    report: String,
    started: Instant,
    status: watch::Sender<Status>,
    cancel: watch::Sender<bool>,
    saving: bool,
}

impl Entry {
    fn current_status(&self) -> Status {
        let mut status = self.status.borrow().clone();
        if !status.phase.terminal() {
            status.duration_ms = ms(self.started.elapsed());
        }
        status
    }
}

pub(super) struct Request {
    pub project: String,
    pub id: String,
    pub report: Report,
    pub settings: Settings,
    pub key: Option<String>,
    pub regenerate: bool,
    pub fingerprint: String,
}

#[derive(Clone, Default, Serialize)]
pub(super) struct Metrics {
    submitted: u64,
    completed: u64,
    failed: u64,
    cancelled: u64,
    cache_hits: u64,
    cache_checks: u64,
    provider_ms: u64,
    provider_calls: u64,
    input_tokens: u64,
    output_tokens: u64,
    database_us: u64,
    database_samples: u64,
    execution_ms: u64,
}

impl Metrics {
    pub fn cache_hit_rate(&self) -> Option<f64> {
        if self.cache_checks == 0 {
            return None;
        }
        Some(self.cache_hits as f64 / self.cache_checks as f64)
    }
}

pub(super) struct Jobs {
    entries: Mutex<HashMap<String, Entry>>,
    metrics: Mutex<HashMap<String, Metrics>>,
    permits: Semaphore,
}

impl Jobs {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            entries: Mutex::new(HashMap::new()),
            metrics: Mutex::new(HashMap::new()),
            permits: Semaphore::new(CONCURRENT),
        })
    }

    fn record(&self, user: &str, update: impl FnOnce(&mut Metrics)) {
        update(
            self.metrics
                .lock()
                .unwrap()
                .entry(user.to_owned())
                .or_default(),
        );
    }

    pub fn metrics(&self, user: &str) -> Metrics {
        self.metrics
            .lock()
            .unwrap()
            .get(user)
            .cloned()
            .unwrap_or_default()
    }

    pub fn record_db(&self, user: &str, elapsed: Duration) {
        self.record(user, |metrics| {
            metrics.database_us += u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
            metrics.database_samples += 1;
        });
    }

    pub fn start(
        self: &Arc<Self>,
        store: Store,
        user: &str,
        request: Request,
    ) -> Result<(String, watch::Receiver<Status>)> {
        let mut entries = self.entries.lock().unwrap();
        entries.retain(|_, entry| {
            !entry.status.borrow().phase.terminal()
                || entry.started.elapsed() < Duration::from_secs(900)
        });
        if let Some((id, entry)) = entries.iter().find(|(_, entry)| {
            entry.user == user
                && entry.project == request.project
                && entry.report == request.id
                && entry.fingerprint == request.fingerprint
                && !entry.status.borrow().phase.terminal()
        }) {
            return Ok((id.clone(), entry.status.subscribe()));
        }
        ensure!(
            entries
                .values()
                .filter(|entry| !entry.status.borrow().phase.terminal())
                .count()
                < ACTIVE_LIMIT,
            "Analysis queue is full. Try again after jobs finish."
        );
        if entries.len() >= HISTORY_LIMIT
            && let Some(id) = entries
                .iter()
                .filter(|(_, entry)| entry.status.borrow().phase.terminal())
                .min_by_key(|(_, entry)| entry.started)
                .map(|(id, _)| id.clone())
        {
            entries.remove(&id);
        }
        let id = auth::token();
        let (status, updates) = watch::channel(Status {
            phase: Phase::Pending,
            received_bytes: 0,
            duration_ms: 0,
            error: None,
        });
        let (cancel, cancelled) = watch::channel(false);
        entries.insert(
            id.clone(),
            Entry {
                user: user.into(),
                fingerprint: request.fingerprint.clone(),
                project: request.project.clone(),
                report: request.id.clone(),
                started: Instant::now(),
                status,
                cancel,
                saving: false,
            },
        );
        drop(entries);
        self.record(user, |metrics| metrics.submitted += 1);
        let jobs = self.clone();
        let job = id.clone();
        let user = user.to_owned();
        tokio::spawn(async move {
            let result = jobs.execute(&store, &user, &job, request, cancelled).await;
            let entries = jobs.entries.lock().unwrap();
            let entry = &entries[&job];
            let duration = ms(entry.started.elapsed());
            let phase = match result {
                Ok(()) => Phase::Completed,
                Err(_) if *entry.cancel.borrow() => Phase::Cancelled,
                Err(_) => Phase::Failed,
            };
            jobs.record(&user, |metrics| {
                metrics.execution_ms += duration;
                match phase {
                    Phase::Completed => metrics.completed += 1,
                    Phase::Failed => metrics.failed += 1,
                    Phase::Cancelled => metrics.cancelled += 1,
                    _ => {}
                }
            });
            entry.status.send_modify(|status| {
                status.phase = phase;
                status.duration_ms = duration;
                status.error = result
                    .err()
                    .filter(|_| phase == Phase::Failed)
                    .map(|error| {
                        if error.downcast_ref::<sqlx::Error>().is_some() {
                            "Analysis storage failed".into()
                        } else {
                            error.to_string()
                        }
                    });
            });
        });
        Ok((id, updates))
    }

    async fn execute(
        &self,
        store: &Store,
        user: &str,
        job: &str,
        request: Request,
        mut cancelled: watch::Receiver<bool>,
    ) -> Result<()> {
        let permit = tokio::select! {
            biased;
            _ = cancelled.wait_for(|value| *value) => anyhow::bail!("Cancelled"),
            permit = self.permits.acquire() => permit?,
        };
        let status = self.entries.lock().unwrap()[job].status.clone();
        status.send_modify(|status| status.phase = Phase::Running);
        let Request {
            project,
            id,
            report,
            settings,
            key,
            regenerate,
            fingerprint,
        } = request;
        ensure!(
            (1..=50).contains(&report.in_scope_count()),
            "Analysis requires 1–50 in-scope OWASP findings"
        );
        let start = Instant::now();
        let cached = if regenerate {
            None
        } else {
            store
                .cached_analysis(user, &project, &id, &fingerprint)
                .await?
        };
        self.record_db(user, start.elapsed());
        self.record(user, |metrics| {
            if !regenerate {
                metrics.cache_checks += 1;
            }
            if cached.is_some() {
                metrics.cache_hits += 1;
            }
        });
        let analysis = match cached {
            Some(analysis) => analysis,
            None => {
                let start = Instant::now();
                let response = tokio::select! {
                    biased;
                    _ = cancelled.wait_for(|value| *value) => Err(anyhow::anyhow!("Cancelled")),
                    result = llm::analyze_with_progress(&settings, key.as_deref(), &report, true, |bytes| {
                        status.send_modify(|status| status.received_bytes = bytes);
                    }) => result,
                };
                self.record(user, |metrics| {
                    metrics.provider_calls += 1;
                    metrics.provider_ms += ms(start.elapsed());
                    if let Ok(analysis) = &response {
                        metrics.input_tokens = metrics
                            .input_tokens
                            .saturating_add(analysis.usage.input.unwrap_or(0));
                        metrics.output_tokens = metrics
                            .output_tokens
                            .saturating_add(analysis.usage.output.unwrap_or(0));
                    }
                });
                response?
            }
        };
        drop(permit);
        {
            let mut entries = self.entries.lock().unwrap();
            ensure!(!*cancelled.borrow(), "Cancelled");
            entries.get_mut(job).unwrap().saving = true;
        }
        let start = Instant::now();
        let result = store
            .save_analysis(user, &project, &id, &fingerprint, &analysis)
            .await;
        self.record_db(user, start.elapsed());
        result
    }

    pub fn status(&self, user: &str, id: &str) -> Result<Status> {
        let entries = self.entries.lock().unwrap();
        let entry = entries
            .get(id)
            .filter(|entry| entry.user == user)
            .context("Job not found")?;
        Ok(entry.current_status())
    }

    pub fn list(&self, user: &str) -> Vec<JobSummary> {
        let entries = self.entries.lock().unwrap();
        let mut jobs: Vec<_> = entries
            .iter()
            .filter(|(_, entry)| entry.user == user)
            .collect();
        jobs.sort_by_key(|(_, entry)| std::cmp::Reverse(entry.started));
        jobs.into_iter()
            .map(|(id, entry)| JobSummary {
                id: id.clone(),
                project: entry.project.clone(),
                report: entry.report.clone(),
                status: entry.current_status(),
            })
            .collect()
    }

    pub fn cancel(&self, user: &str, id: &str) -> Result<()> {
        let entries = self.entries.lock().unwrap();
        let entry = entries
            .get(id)
            .filter(|entry| entry.user == user)
            .context("Job not found")?;
        ensure!(
            !entry.status.borrow().phase.terminal() && !entry.saving,
            "Job has already finished or is saving"
        );
        entry.cancel.send_replace(true);
        Ok(())
    }
}

fn ms(duration: Duration) -> u64 {
    duration.as_millis().try_into().unwrap_or(u64::MAX)
}
