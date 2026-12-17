use super::{lock_state, state};
use crate::{
    auth,
    domain::{Rule, catalog, extensions, imported_header_rules},
    legacy_evidence,
    llm::{self, Analysis, LegacyGuidance, Provider, Settings},
    model::{HarEntry, Project},
    report::{INSUFFICIENT, Report},
    storage::Store,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::Path,
};

const HELP: &str = "RustScope — security report interpretation

Usage:
  rustscope [-h | --help | -V | --version]
  rustscope account USER
  rustscope ls
  rustscope new PROJECT
  rustscope project member PROJECT USER viewer|reviewer
  rustscope import PROJECT FILE
  rustscope run PROJECT
  rustscope history PROJECT
  rustscope show PROJECT REPORT [-j]
  rustscope --connect [openai|anthropic|gemini|ollama|openai-compatible]
  rustscope ai PROJECT REPORT [-r]

Use report IDs from history. Existing reports can be viewed without a provider.";

pub(super) async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] | ["-h" | "--help"] => {
            println!("{HELP}");
            return Ok(());
        }
        ["-V" | "--version"] => {
            println!("rustscope {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        ["account", _]
        | ["ls"]
        | ["new", _]
        | ["project", "member", _, _, _]
        | ["import", _, _]
        | ["run", _]
        | ["history", _]
        | ["show", _, _]
        | ["show", _, _, "-j"]
        | ["ai", _, _]
        | ["ai", _, _, "-r"]
        | ["--connect"]
        | ["--connect", _] => {}
        _ => bail!("Invalid command. Run rustscope --help."),
    }

    let dir = state();
    let _lock = lock_state(&dir)?;
    if let ["account", user] = args.as_slice() {
        return auth::add_account(&dir, user);
    }
    let mut tty = Terminal::open()?;
    let user = tty.ask("Account: ")?;
    let password = rpassword::prompt_password("Password or account token: ")?;
    ensure!(
        auth::authenticate(&dir, &user, &password),
        "Invalid account or credential"
    );
    drop(password);
    let store = Store::open(&dir.join("rustscope.sqlite")).await?;
    match args.as_slice() {
        ["ls"] => {
            for (id, name, role) in store.projects_with_roles(&user).await? {
                println!("{id}\t{}\t{role}", clean(&name));
            }
        }
        ["new", id] => {
            ensure!(
                auth::label(id),
                "Project ID must use 1–80 bytes of letters, numbers, periods, hyphens or underscores"
            );
            let project = Project {
                id: (*id).to_owned(),
                name: (*id).to_owned(),
                base: String::new(),
                expires: 0,
                challenge: String::new(),
                verified: false,
                demo: false,
                upgrade: false,
            };
            store
                .create(&user, &project)
                .await
                .context("Could not create project; check that its ID is unused")?;
            println!("Created project {id}");
        }
        ["project", "member", project, member, role] => {
            ensure!(
                *member != user && auth::account_exists(&dir, member),
                "Choose an existing account other than the owner"
            );
            store.member(&user, project, member, role).await?;
            println!("{member} is now a {role} on {project}");
        }
        ["import", project, path] => {
            store.owner(&user, project).await?;
            let report = Report::read(Path::new(path))?;
            let id = store.save_import(&user, project, &report).await?;
            println!("i:{id} · {}", clean(&report.title));
        }
        ["run", project] => {
            let (id, _) = store
                .imports(&user, project)
                .await?
                .first()
                .copied()
                .context("Import a report with rustscope import PROJECT FILE first")?;
            generate(&store, &user, project, &format!("i:{id}"), false, &mut tty).await?;
        }
        ["history", project] => history(&store, &user, project).await?,
        ["show", project, report, ..] => {
            show(&store, &user, project, report, args.len() == 4).await?
        }
        ["ai", project, report, ..] => {
            generate(&store, &user, project, report, args.len() == 4, &mut tty).await?
        }
        ["--connect", ..] => setup(&store, &user, &mut tty, args.get(1).copied()).await?,
        _ => unreachable!(),
    }
    Ok(())
}
struct Terminal {
    #[cfg(unix)]
    input: BufReader<File>,
    #[cfg(windows)]
    input: File,
    output: File,
}

impl Terminal {
    fn open() -> Result<Self> {
        #[cfg(unix)]
        let (input, output) = ("/dev/tty", "/dev/tty");
        #[cfg(windows)]
        let (input, output) = ("CONIN$", "CONOUT$");
        let input =
            File::open(input).context("An interactive terminal is required for authentication")?;
        Ok(Self {
            #[cfg(unix)]
            input: BufReader::new(input),
            #[cfg(windows)]
            input,
            output: OpenOptions::new().write(true).open(output)?,
        })
    }

    fn ask(&mut self, prompt: &str) -> Result<String> {
        self.output.write_all(prompt.as_bytes())?;
        self.output.flush()?;
        let input = self.read_line()?;
        Ok(input.trim().to_owned())
    }

    #[cfg(unix)]
    fn read_line(&mut self) -> Result<String> {
        let mut input = String::new();
        ensure!(
            self.input.by_ref().take(4097).read_line(&mut input)? != 0,
            "Terminal input ended"
        );
        ensure!(input.len() <= 4096, "Terminal input exceeded 4096 bytes");
        Ok(input)
    }

    #[cfg(windows)]
    fn read_line(&mut self) -> Result<String> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Console::ReadConsoleW;

        let mut buffer = [0u16; 4097];
        let mut read = 0;
        let success = unsafe {
            ReadConsoleW(
                self.input.as_raw_handle(),
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut read,
                std::ptr::null(),
            )
        };
        if success == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        ensure!(read != 0, "Terminal input ended");
        ensure!(
            (read as usize) < buffer.len(),
            "Terminal input exceeded 4096 characters"
        );
        Ok(String::from_utf16(&buffer[..read as usize])?)
    }
}

fn clean(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                ' '
            } else {
                c
            }
        })
        .collect()
}

async fn history(store: &Store, user: &str, project: &str) -> Result<()> {
    let (_, role) = store.access(user, project).await?;
    let mut rows = Vec::new();
    for (id, at) in store.imports(user, project).await? {
        rows.push((at, format!("i:{id}\tImported report")));
    }
    for scan in store.scans(user, project).await? {
        rows.push((
            scan.at,
            format!("s:{}\tAssessment archive\t{}", scan.id, scan.status),
        ));
    }
    if role == "owner" {
        for (id, report) in store.header_reviews(user, project).await? {
            let kind = match report.har {
                Some(summary) if summary.browser => "Browser Capture archive",
                Some(_) => "HAR archive",
                None => "Header Review",
            };
            rows.push((
                report.assessed_at,
                format!("h:{id}\t{kind}\tHTTP {}", report.status),
            ));
        }
    }
    rows.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    for (_, row) in rows {
        println!("{row}");
    }
    Ok(())
}

fn report_number(id: &str, prefix: &str) -> Result<i64> {
    id.strip_prefix(prefix)
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| *value > 0 && id == format!("{prefix}{value}"))
        .context("Use a report ID from rustscope history")
}

async fn archive(store: &Store, user: &str, project: &str, id: &str) -> Result<Value> {
    Ok(if let Some(scan_id) = id.strip_prefix("s:") {
        let scan = store
            .scans(user, project)
            .await?
            .into_iter()
            .find(|scan| scan.id == scan_id)
            .context("Assessment archive not found")?;
        let reviews = store.reviews(user, project, scan_id).await?;
        let resource = url::Url::parse(&scan.target)
            .ok()
            .filter(|url| matches!(url.scheme(), "http" | "https") && url.has_host())
            .map(|url| {
                let path = hex::encode(Sha256::digest(url.path().as_bytes()));
                format!("{} (path/{path})", url.origin().ascii_serialization())
            })
            .unwrap_or_else(|| "[redacted]".into());
        json!({
            "report_id": id, "project_id": project, "type": "live_assessment",
            "status": scan.status, "release": scan.release, "environment": scan.environment,
            "resource": resource, "assessed_at": scan.observed_at,
            "deterministic_findings": scan.results, "reviewer_decisions": reviews, "ai_guidance": null,
        })
    } else {
        let review = report_number(id, "h:")?;
        let report = store.header_review(user, project, review).await?;
        let mut data = json!({
            "report_id": id, "project_id": project, "type": "header_review",
            "http_status": report.status, "assessed_at": report.assessed_at, "resource": report.target,
            "deterministic_findings": report.observations,
            "ai_guidance": store.guidance(user, project, review).await?,
        });
        if let Some(summary) = report.har {
            data["type"] = json!(if summary.browser {
                "browser_capture_archive"
            } else {
                "har_archive"
            });
            data["recorded_entries"] = json!(
                store
                    .har_entries(review, 0, summary.total)
                    .await?
                    .into_iter()
                    .map(|entry| match entry {
                        HarEntry::Reviewed {
                            method,
                            status,
                            target,
                            observations,
                        } => json!({
                            "Reviewed": {"method": method, "status": status, "target": target,
                                "deterministic_findings": observations}
                        }),
                        HarEntry::Skipped(reason) => json!({"Skipped": reason}),
                    })
                    .collect::<Vec<_>>()
            );
            data["archive_summary"] = json!(summary);
        }
        data
    })
}

async fn show(store: &Store, user: &str, project: &str, id: &str, as_json: bool) -> Result<()> {
    let analysis = store.analysis(user, project, id).await?;
    if id.starts_with("i:") {
        let report = store
            .imported(user, project, report_number(id, "i:")?)
            .await?;
        return display(id, &report, analysis.as_ref(), as_json);
    }
    let mut data = archive(store, user, project, id).await?;
    if let Some(analysis) = analysis {
        let report = Report::archive(&data);
        data["analysis"] = structured(id, &report, Some(&analysis));
    }
    if as_json {
        println!("{}", serde_json::to_string_pretty(&data)?);
        return Ok(());
    }
    print_archive(id, &data)?;
    if !data["analysis"].is_null() {
        let analysis: Analysis = serde_json::from_value(data["analysis"]["ai_guidance"].clone())?;
        display(id, &Report::archive(&data), Some(&analysis), false)?;
    }
    Ok(())
}

fn print_archive(id: &str, data: &Value) -> Result<()> {
    print!("{id} · {}", data["type"].as_str().unwrap_or_default());
    if let Some(status) = data["status"].as_str() {
        print!(" · {status}");
    }
    if let Some(status) = data["http_status"].as_u64() {
        print!(" · HTTP {status}");
    }
    println!();
    if let Some(resource) = data["resource"].as_str() {
        println!("Resource: {}", clean(resource));
    }
    print_findings(&data["deterministic_findings"]);
    if let Some(entries) = data["recorded_entries"].as_array() {
        for (index, entry) in entries.iter().enumerate() {
            if let Some(reviewed) = entry.get("Reviewed") {
                let target = reviewed["target"].as_str().unwrap_or_default();
                println!(
                    "Response {} · {} · HTTP {}",
                    index + 1,
                    clean(target),
                    reviewed["status"]
                );
                print_observations(&reviewed["deterministic_findings"], &[]);
            } else if let Some(reason) = entry["Skipped"].as_str() {
                println!("Response {} skipped · {}", index + 1, clean(reason));
            }
        }
    }
    if let Some(decisions) = data["reviewer_decisions"]
        .as_array()
        .filter(|decisions| !decisions.is_empty())
    {
        println!("Reviewer decisions");
        for decision in decisions {
            println!(
                "{} · {} · {}",
                clean(decision["rule"].as_str().unwrap_or_default()),
                clean(decision["decision"].as_str().unwrap_or_default()),
                clean(&legacy_evidence::evidence(
                    decision["rationale"].as_str().unwrap_or_default()
                ))
            );
        }
    }
    if !data["ai_guidance"].is_null() {
        print_guidance(&serde_json::from_value(data["ai_guidance"].clone())?);
    }
    Ok(())
}

fn print_findings(observations: &Value) {
    println!("Deterministic findings");
    let mut rules = imported_header_rules();
    rules.extend(catalog());
    rules.extend(extensions());
    print_observations(observations, &rules);
}

fn print_observations(observations: &Value, rules: &[Rule]) {
    for item in observations.as_array().into_iter().flatten() {
        let rule = item["rule"].as_str().unwrap_or_default();
        let outcome = item["outcome"].as_str().unwrap_or_default();
        println!(
            "{} · {} · {}",
            clean(rule),
            clean(outcome),
            clean(&legacy_evidence::evidence(
                item["observed"].as_str().unwrap_or_default()
            ))
        );
        if outcome == "Finding"
            && let Some(entry) = rules.iter().find(|r| r.id == rule)
        {
            println!("  Built-in remediation: {}", clean(entry.remediation));
        }
    }
}

fn print_guidance(guidance: &LegacyGuidance) {
    println!(
        "AI guidance · {} · {} · generated at Unix {}",
        guidance.provider,
        clean(&guidance.model),
        guidance.generated_at
    );
    for item in &guidance.items {
        println!(
            "{} · AI priority {}\n  {}\n  Suggested fix: {}",
            clean(&item.rule_id),
            item.priority,
            clean(&item.explanation),
            clean(&item.fix)
        );
    }
}

fn structured(id: &str, report: &Report, analysis: Option<&Analysis>) -> Value {
    json!({
        "report_id": id,
        "title": report.title,
        "existing_findings": report.findings.iter().enumerate().map(|(index, finding)| json!({
            "finding": index + 1,
            "title": finding.title,
            "rule_id": finding.rule_id,
            "recorded_category": finding.category,
            "recorded_severity": finding.severity,
            "supporting_evidence": finding.evidence,
            "remediation_priority": finding.severity.priority(),
        })).collect::<Vec<_>>(),
        "limitations": INSUFFICIENT,
        "ai_guidance": analysis,
    })
}

fn display(id: &str, report: &Report, analysis: Option<&Analysis>, as_json: bool) -> Result<()> {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&structured(id, report, analysis))?
        );
        return Ok(());
    }
    println!("{id} · {}", clean(&report.title));
    if let Some(analysis) = analysis {
        println!(
            "AI executive summary · {}",
            clean(&analysis.guidance.executive_summary)
        );
        println!(
            "Provider and model · {} / {}",
            analysis.provider,
            clean(&analysis.model)
        );
        println!("Generated at Unix {}", analysis.generated_at);
    }
    println!("Existing findings");
    if report.findings.is_empty() {
        println!("No findings recorded.");
    }
    for (index, finding) in report.findings.iter().enumerate() {
        println!(
            "{}. {} · Recorded severity {:?} · Remediation priority {}",
            index + 1,
            clean(&finding.title),
            finding.severity,
            finding.severity.priority()
        );
        println!(
            "   Supporting evidence · {}",
            if finding.evidence.trim().is_empty() {
                "No evidence recorded".into()
            } else {
                clean(&finding.evidence)
            }
        );
        if let Some(item) = analysis.and_then(|value| value.guidance.findings.get(index)) {
            println!("   AI risk explanation · {}", clean(&item.risk_explanation));
            println!(
                "   AI recommended remediation · {}",
                clean(&item.recommended_remediation)
            );
        }
    }
    println!("Limitations · {INSUFFICIENT}");
    if let Some(analysis) = analysis {
        println!("AI limitations · {}", clean(&analysis.guidance.limitations));
    }
    Ok(())
}

async fn generate(
    store: &Store,
    user: &str,
    project: &str,
    id: &str,
    replace: bool,
    tty: &mut Terminal,
) -> Result<()> {
    let (report, legacy) = if id.starts_with("i:") {
        (
            store
                .imported(user, project, report_number(id, "i:")?)
                .await?,
            None,
        )
    } else {
        let archive = archive(store, user, project, id).await?;
        (
            Report::archive(&archive),
            archive
                .get("ai_guidance")
                .filter(|value| !value.is_null())
                .cloned(),
        )
    };
    if !replace {
        if let Some(saved) = store.analysis(user, project, id).await? {
            return display(id, &report, Some(&saved), false);
        }
        if let Some(legacy) = legacy {
            print_guidance(&serde_json::from_value(legacy)?);
            return Ok(());
        }
    }
    store.owner(user, project).await?;
    if report.findings.is_empty() {
        return display(id, &report, None, false);
    }
    ensure!(
        report.findings.len() <= 50,
        "Analysis supports up to 50 findings. Import a smaller report."
    );
    let (settings, key) = store
        .connection(user)
        .await?
        .context("Configure a provider with rustscope --connect")?;
    let endpoint = settings.validate()?;
    writeln!(
        tty.output,
        "Send finding numbers, recorded severity, categories, and built-in catalog descriptions to {} ({}) using {}?",
        settings.provider,
        endpoint.origin().ascii_serialization(),
        clean(&settings.model)
    )?;
    if !tty
        .ask(if replace {
            "Regenerate saved guidance? [y/N] "
        } else {
            "Generate and save guidance? [y/N] "
        })?
        .eq_ignore_ascii_case("y")
    {
        return Ok(());
    }
    let analysis = llm::analyze(&settings, key.as_deref(), &report).await?;
    store.save_analysis(user, project, id, &analysis).await?;
    display(id, &report, Some(&analysis), false)
}

async fn setup(
    store: &Store,
    user: &str,
    tty: &mut Terminal,
    provider: Option<&str>,
) -> Result<()> {
    let provider: Provider = match provider {
        Some(provider) => provider.parse()?,
        None => tty
            .ask("Provider (openai, anthropic, gemini, ollama, openai-compatible): ")?
            .parse()?,
    };
    let existing = store
        .connection(user)
        .await?
        .filter(|(settings, _)| settings.provider == provider);
    let mut settings = Settings::defaults(provider, String::new());
    if let Some((saved, _)) = &existing {
        settings.endpoint.clone_from(&saved.endpoint);
        settings.model.clone_from(&saved.model);
        settings.timeout_seconds = saved.timeout_seconds;
        settings.max_output_tokens = saved.max_output_tokens;
    }
    let endpoint = tty.ask("API base URL (Enter keeps default or existing): ")?;
    let model = tty.ask("Model ID (Enter keeps existing): ")?;
    let timeout = tty.ask(&format!(
        "Request timeout in seconds [{}]: ",
        settings.timeout_seconds
    ))?;
    let tokens = tty.ask(&format!(
        "Maximum output tokens [{}]: ",
        settings.max_output_tokens
    ))?;
    if !endpoint.is_empty() {
        settings.endpoint = endpoint;
    }
    if !model.is_empty() {
        settings.model = model;
    }
    if !timeout.is_empty() {
        settings.timeout_seconds = timeout.parse().context("Invalid timeout")?;
    }
    if !tokens.is_empty() {
        settings.max_output_tokens = tokens.parse().context("Invalid output token count")?;
    }
    let url = settings.validate()?;
    writeln!(
        tty.output,
        "Credential destination · {}",
        url.origin().ascii_serialization()
    )?;
    let entered =
        rpassword::prompt_password("API key (Enter keeps existing for this URL, or skips): ")?;
    let key = if entered.is_empty() {
        existing
            .filter(|(saved, _)| saved.endpoint == settings.endpoint)
            .and_then(|(_, key)| key)
    } else {
        ensure!(
            entered.len() <= 4096 && entered.bytes().all(|byte| byte.is_ascii_graphic()),
            "Invalid API key"
        );
        Some(entered)
    };
    ensure!(
        !provider.requires_key() || key.is_some(),
        "This provider requires an API key"
    );
    ensure!(
        key.as_ref()
            .is_none_or(|key| !settings.model.contains(key) && !settings.endpoint.contains(key)),
        "API keys must appear only in the credential field"
    );
    store
        .save_connection(user, &settings, key.as_deref())
        .await?;
    println!("Provider settings saved");
    Ok(())
}
