use super::{
    lock_state,
    services::{self, archive, report_number, structured},
    state,
};
use crate::{
    auth,
    domain::{Rule, SUPPORTED_OWASP_CATEGORIES, catalog, imported_header_rules, is_excluded_rule},
    legacy_evidence,
    llm::{self, Analysis, LegacyGuidance, Provider, Settings},
    report::{INSUFFICIENT, Report},
    storage::Store,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::PathBuf,
};

const HELP: &str = "RustScope — check an HTTPS response or evaluate local evidence

Usage:
  rustscope [-h | --help | -V | --version]
  rustscope check HTTPS_URL [--bundle FILE] [--format json] [--junit FILE]
  rustscope check --bundle FILE [--format json] [--mode standard|hardcore]
                  [--local-model MODEL] [--fail-on fail|incomplete]
                  [--min-severity LEVEL] [--junit FILE]
  rustscope diff BEFORE AFTER [--format json]
  rustscope next RESULT [--id CHECK_ID] [--format json]
  rustscope bundle --manifest FILE [--evidence FILE]... [--output FILE]
  rustscope viz [RESULT] [--baseline FILE] [--port PORT] [--no-open]
  rustscope account USER
  rustscope account USER --password
  rustscope ls
  rustscope new PROJECT
  rustscope project member PROJECT USER viewer|reviewer
  rustscope project rename PROJECT NAME
  rustscope project remove-member PROJECT USER
  rustscope import PROJECT FILE
  rustscope import PROJECT --run RUN
  rustscope run PROJECT
  rustscope history PROJECT
  rustscope show PROJECT REPORT [-j | --assessment]
  rustscope --connect [PROVIDER]
  rustscope providers
  rustscope provider add
  rustscope provider edit|remove|test|use PROFILE
  rustscope models PROFILE
  rustscope ai PROJECT REPORT [-r] [--provider PROFILE] [--model MODEL]
               [--background [--port PORT]]
  rustscope job status|cancel ID [--port PORT]
  rustscope job list [--port PORT]
  rustscope metrics [--port PORT]
  rustscope webapp [--port PORT]

Use report IDs from history. Existing reports can be viewed without a provider.
Background jobs and metrics use a running viz workbench (port 3101 by default).";

pub(super) fn startup(args: &[String]) -> bool {
    match args {
        [] => print_help(),
        [arg] if matches!(arg.as_str(), "-h" | "--help") => print_help(),
        [arg] if matches!(arg.as_str(), "-V" | "--version") => {
            println!("rustscope {}", env!("CARGO_PKG_VERSION"));
        }
        _ => return false,
    }
    true
}

fn print_help() {
    println!("{HELP}\n\nSupported OWASP Top 10:2025 categories");
    for (id, title) in SUPPORTED_OWASP_CATEGORIES {
        println!("  {id} — {title}");
    }
    println!("Coverage is limited to available report evidence.");
    super::workbench::print_help();
}

pub(super) async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if startup(&args) {
        return Ok(());
    }
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    if let [
        command @ ("check" | "diff" | "next" | "bundle" | "viz" | "history" | "findings" | "review"
        | "export" | "advise" | "save" | "report" | "policy" | "timeline" | "coverage"
        | "capabilities"),
        options @ ..,
    ] = args.as_slice()
        && (*command != "history" || options.first().is_none_or(|option| option.starts_with('-')))
    {
        match super::evidence_cli::run(command, options).await {
            Ok(0) => return Ok(()),
            Ok(code) => std::process::exit(code),
            Err(error) => {
                eprintln!("rustscope {command}: {}", clean(&format!("{error:#}")));
                std::process::exit(2);
            }
        }
    }
    match args.as_slice() {
        ["account", _]
        | ["account", _, "--password"]
        | ["ls"]
        | ["new", _]
        | ["project", "member", _, _, _]
        | ["project", "rename" | "remove-member", _, _]
        | ["import", _, _]
        | ["import", _, "--run", _]
        | ["run", _]
        | ["history", _]
        | ["show", _, _]
        | ["show", _, _, "-j" | "--assessment"]
        | ["providers"]
        | ["provider", "add"]
        | ["provider", "edit" | "remove" | "test" | "use", _]
        | ["models", _]
        | ["--connect"]
        | ["--connect", _] => {}
        ["ai", _, _, flags @ ..] => {
            AnalysisOptions::parse(flags)?;
        }
        ["job", "status" | "cancel", _, ..] | ["job", "list", ..] | ["metrics", ..] => {}
        ["webapp"] => return super::viz::serve(None, None, 3100, false).await,
        ["webapp", "--port", port] => {
            return super::viz::serve(None, None, port.parse().context("Invalid port")?, false)
                .await;
        }
        _ => bail!("Invalid command. Run rustscope --help."),
    }

    let workbench = match args.as_slice() {
        ["job", operation @ ("status" | "cancel"), id, flags @ ..] => {
            let action = if *operation == "status" {
                "job"
            } else {
                "cancel_job"
            };
            Some((
                workbench_port(flags)?,
                serde_json::json!({"action":action,"id":id}),
            ))
        }
        ["metrics", flags @ ..] => Some((
            workbench_port(flags)?,
            serde_json::json!({"action":"metrics"}),
        )),
        ["job", "list", flags @ ..] => {
            Some((workbench_port(flags)?, serde_json::json!({"action":"jobs"})))
        }
        _ => None,
    };

    let dir = state();
    if let ["account", user] = args.as_slice() {
        return auth::add_account(&dir, user);
    }
    if let ["account", user, "--password"] = args.as_slice() {
        let password = rpassword::prompt_password("New password: ")?;
        let confirmation = rpassword::prompt_password("Confirm password: ")?;
        ensure!(password == confirmation, "Passwords do not match");
        return auth::create_account(&dir, user, &password);
    }
    let mut tty = Terminal::open()?;
    let user = tty.ask("Account: ")?;
    let password = rpassword::prompt_password("Password or account token: ")?;
    ensure!(
        auth::authenticate(&dir, &user, &password),
        "Invalid account or credential"
    );
    if let Some((port, action)) = workbench {
        let response = super::web::command(&dir, &user, &password, port, action).await?;
        println!("{response}");
        return Ok(());
    }
    let password = matches!(args.as_slice(), ["ai", ..]).then_some(password);
    let store = {
        let _lock = lock_state(&dir)?;
        Store::open(&dir.join("rustscope.sqlite")).await?
    };
    match args.as_slice() {
        ["ls"] => {
            for (id, name, role) in store.projects_with_roles(&user).await? {
                println!("{id}\t{}\t{role}", clean(&name));
            }
        }
        ["new", id] => {
            services::create_project(&store, &user, id).await?;
            println!("Created project {id}");
        }
        ["project", "member", project, member, role] => {
            services::member(&store, &dir, &user, project, member, role).await?;
            println!("{member} is now a {role} on {project}");
        }
        ["project", "rename", project, name] => {
            store.rename_project(&user, project, name).await?;
            println!("Renamed {project}");
        }
        ["project", "remove-member", project, member] => {
            store.remove_member(&user, project, member).await?;
            println!("Removed {member} from {project}");
        }
        ["import", project, source @ ..] => {
            store.owner(&user, project).await?;
            let report = match source {
                ["--run", run] => Report::from_value(super::workbench::resolve(run).await?)?,
                [path] => {
                    let path = PathBuf::from(path);
                    tokio::task::spawn_blocking(move || Report::read(&path)).await??
                }
                _ => unreachable!(),
            };
            let title = clean(&report.title);
            let id = store.save_import(&user, project, report).await?;
            println!("i:{id} · {title}");
        }
        ["run", project] => {
            let (id, _) = store
                .imports(&user, project)
                .await?
                .first()
                .copied()
                .context("Import a report with rustscope import PROJECT FILE first")?;
            generate(
                &store,
                &user,
                project,
                &format!("i:{id}"),
                AnalysisOptions::default(),
                None,
                &mut tty,
            )
            .await?;
        }
        ["history", project] => {
            for (_, row) in services::history(&store, &user, project).await? {
                println!("{row}");
            }
        }
        ["show", project, report, "--assessment"] => {
            let exported = services::export(&store, &user, project, report).await?;
            let assessment = exported
                .get("assessment")
                .filter(|value| value.is_object())
                .context("This report does not contain an assessment snapshot")?;
            println!("{}", serde_json::to_string_pretty(assessment)?);
        }
        ["show", project, report, ..] => {
            show(&store, &user, project, report, args.len() == 4).await?
        }
        ["ai", project, report, flags @ ..] => {
            generate(
                &store,
                &user,
                project,
                report,
                AnalysisOptions::parse(flags)?,
                password.as_deref(),
                &mut tty,
            )
            .await?
        }
        ["--connect", ..] => {
            setup(&store, &user, &mut tty, args.get(1).copied(), None, false).await?
        }
        ["providers"] => {
            for profile in store.profiles(&user).await? {
                println!(
                    "{}\t{}\t{}{}",
                    clean(&profile.name),
                    profile.settings.provider,
                    clean(&profile.settings.model),
                    if profile.is_default { "\tdefault" } else { "" }
                );
            }
        }
        ["provider", "add"] => {
            let name = tty.ask("Profile name: ")?;
            ensure!(auth::label(&name), "Invalid profile name");
            setup(&store, &user, &mut tty, None, Some(&name), false).await?;
        }
        ["provider", "edit", name] => {
            setup(&store, &user, &mut tty, None, Some(name), true).await?
        }
        ["provider", "remove", name] => {
            if tty
                .ask("Remove this profile? [y/N] ")?
                .eq_ignore_ascii_case("y")
            {
                store.remove_profile(&user, name).await?;
            }
        }
        ["provider", "use", name] => store.use_profile(&user, name).await?,
        ["provider", "test", name] | ["models", name] => {
            let (settings, key) = store.configured(&user, Some(name), None).await?;
            let models = llm::models(&settings, key.as_deref()).await?;
            if args[0] == "models" {
                for model in models {
                    println!("{model}");
                }
            } else {
                services::check_model(&settings, &models)?;
                println!("Connected · model listed");
            }
        }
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

pub(super) fn clean(value: &str) -> String {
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

async fn show(store: &Store, user: &str, project: &str, id: &str, as_json: bool) -> Result<()> {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&services::export(store, user, project, id).await?)?
        );
        return Ok(());
    }
    let analysis = store.analysis(user, project, id).await?;
    if id.starts_with("i:") {
        let report = store
            .imported(user, project, report_number(id, "i:")?)
            .await?;
        return display(id, &report, analysis.as_ref(), as_json);
    }
    let data = archive(store, user, project, id).await?;
    print_archive(id, &data)?;
    if let Some(analysis) = analysis {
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
                if decision["assessment_scope"] == "out_of_scope" {
                    format!(
                        "Out of scope · Recorded decision {}",
                        clean(decision["decision"].as_str().unwrap_or_default())
                    )
                } else {
                    clean(decision["decision"].as_str().unwrap_or_default())
                },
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
    print_observations(observations, &rules);
}

fn print_observations(observations: &Value, rules: &[Rule]) {
    for item in observations.as_array().into_iter().flatten() {
        let rule = item["rule"].as_str().unwrap_or_default();
        let outcome = item["outcome"].as_str().unwrap_or_default();
        println!(
            "{} · {} · {}",
            clean(rule),
            if item["assessment_scope"] == "out_of_scope" {
                format!("Out of scope · Recorded outcome {}", clean(outcome))
            } else {
                clean(outcome)
            },
            clean(&legacy_evidence::evidence(
                item["observed"].as_str().unwrap_or_default()
            ))
        );
        if outcome == "Finding"
            && item["assessment_scope"] != "out_of_scope"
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
            "{}{} · AI priority {}\n  {}\n  Suggested fix: {}",
            clean(&item.rule_id),
            if is_excluded_rule(&item.rule_id) {
                " · Out of scope (historical guidance)"
            } else {
                ""
            },
            item.priority,
            clean(&item.explanation),
            clean(&item.fix)
        );
    }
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
            "{} · {}",
            if analysis.scope_version.is_none() {
                "Historical AI executive summary"
            } else {
                "AI executive summary"
            },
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
    if !report.http_responses.is_empty() {
        println!("Recorded HTTP coverage · {}", report.coverage());
    }
    if report.findings.is_empty() {
        println!("No findings recorded.");
    }
    for (index, finding) in report.findings.iter().enumerate() {
        let scope = finding.assessment_scope();
        let classification = match scope {
            "out_of_scope" => " · Out of scope".into(),
            "unclassified" => " · OWASP category unclassified".into(),
            _ => finding
                .owasp_category()
                .map_or_else(String::new, |id| format!(" · {id}:2025")),
        };
        println!(
            "{}. {}{} · Recorded severity {:?}{}",
            index + 1,
            clean(&finding.title),
            classification,
            finding.severity,
            if scope == "in_scope" {
                format!(" · Remediation priority {}", finding.severity.priority())
            } else {
                String::new()
            }
        );
        println!(
            "   Supporting evidence · {}",
            if finding.evidence.trim().is_empty() {
                "No evidence recorded".into()
            } else {
                clean(&finding.evidence)
            }
        );
        if let Some(item) = analysis.and_then(|value| {
            value
                .guidance
                .findings
                .iter()
                .find(|item| item.finding == index + 1)
        }) {
            match scope {
                "out_of_scope" => println!("   Historical guidance · Out of scope"),
                "unclassified" => println!("   Historical guidance · Unclassified"),
                _ => {}
            }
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
    options: AnalysisOptions<'_>,
    password: Option<&str>,
    tty: &mut Terminal,
) -> Result<()> {
    let (report, legacy) = services::analysis_input(store, user, project, id).await?;
    if !options.replace && options.profile.is_none() && options.model.is_none() {
        if options.background.is_none()
            && let Some(saved) = store.analysis(user, project, id).await?
        {
            return display(id, &report, Some(&saved), false);
        }
        if let Some(legacy) = &legacy {
            print_guidance(&serde_json::from_value(legacy.clone())?);
            return Ok(());
        }
    }
    store.owner(user, project).await?;
    if report.in_scope_count() == 0 {
        println!("No recorded findings are eligible for guidance in the current scope.");
        return display(id, &report, None, false);
    }
    ensure!(
        report.in_scope_count() <= 50,
        "Analysis supports up to 50 eligible findings. Import a smaller report."
    );
    let (settings, key) = store
        .configured(user, options.profile, options.model)
        .await?;
    let replace =
        options.replace || legacy.is_some() || store.analysis(user, project, id).await?.is_some();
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
    if let Some(port) = options.background {
        let response = super::web::command(
            &state(),
            user,
            password.context("Background analysis requires credentials")?,
            port,
            serde_json::json!({
                "action": "analyze",
                "project": project,
                "report": id,
                "profile": options.profile,
                "model": settings.model,
                "destination": settings.endpoint,
                "regenerate": options.replace || legacy.is_some(),
                "background": true,
            }),
        )
        .await?;
        println!("{response}");
        return Ok(());
    }
    let analysis = services::generate(
        store,
        services::AnalysisRequest {
            user,
            project,
            id,
            report: &report,
            settings: &settings,
            key: key.as_deref(),
            regenerate: options.replace,
        },
    )
    .await?;
    display(id, &report, Some(&analysis), false)
}

async fn setup(
    store: &Store,
    user: &str,
    tty: &mut Terminal,
    provider: Option<&str>,
    name: Option<&str>,
    edit: bool,
) -> Result<()> {
    let existing = if let Some(name) = name.filter(|_| edit) {
        Some(
            store
                .connection(user, Some(name))
                .await?
                .context("Profile not found")?,
        )
    } else {
        None
    };
    let provider: Provider = match (provider, &existing) {
        (Some(provider), _) => provider.parse()?,
        (_, Some((settings, _))) => {
            let value = tty.ask(&format!("Provider [{}]: ", settings.provider))?;
            if value.is_empty() {
                settings.provider
            } else {
                value.parse()?
            }
        }
        _ => tty.ask("Provider: ")?.parse()?,
    };
    let connect = name.is_none();
    let (name, existing) = if connect {
        let profiles = store.profiles(user).await?;
        let name = profiles
            .iter()
            .find(|profile| profile.name == provider.id() && profile.settings.provider == provider)
            .or_else(|| {
                profiles
                    .iter()
                    .find(|profile| profile.is_default && profile.settings.provider == provider)
            })
            .map(|profile| profile.name.clone())
            .unwrap_or_else(|| provider.id().into());
        let existing = store.connection(user, Some(&name)).await?;
        ensure!(
            existing
                .as_ref()
                .is_none_or(|(settings, _)| settings.provider == provider),
            "A different provider already uses this profile name. Use rustscope provider add."
        );
        (name, existing)
    } else {
        (name.context("Profile name is required")?.into(), existing)
    };
    let edit = edit || existing.is_some();
    let mut settings = existing
        .as_ref()
        .filter(|(settings, _)| settings.provider == provider)
        .map(|(settings, _)| settings.clone())
        .unwrap_or_else(|| Settings::defaults(provider, String::new()));
    let endpoint = tty.ask("API base URL (Enter keeps default or existing): ")?;
    if !endpoint.is_empty() {
        settings.endpoint = endpoint;
    }
    let model = tty.ask("Model ID (Enter keeps existing): ")?;
    if !model.is_empty() {
        settings.model = model;
    }
    let timeout = tty.ask(&format!(
        "Request timeout in seconds [{}]: ",
        settings.timeout_seconds
    ))?;
    let tokens = tty.ask(&format!(
        "Maximum output tokens [{}]: ",
        settings.max_output_tokens
    ))?;
    let temperature = tty.ask("Temperature (Enter keeps existing, auto clears): ")?;
    if !timeout.is_empty() {
        settings.timeout_seconds = timeout.parse().context("Invalid timeout")?;
    }
    if !tokens.is_empty() {
        settings.max_output_tokens = tokens.parse().context("Invalid output token count")?;
    }
    if temperature == "auto" {
        settings.temperature = None;
    } else if !temperature.is_empty() {
        settings.temperature = Some(temperature.parse().context("Invalid temperature")?);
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
            .filter(|(saved, _)| {
                saved.endpoint == settings.endpoint && saved.provider == settings.provider
            })
            .and_then(|(_, key)| key)
    } else {
        Some(entered)
    };
    store
        .save_profile(user, &name, &settings, key.as_deref(), edit)
        .await?;
    if connect {
        store.use_profile(user, &name).await?;
    }
    println!("Provider settings saved · {name}");
    Ok(())
}

#[derive(Default)]
struct AnalysisOptions<'a> {
    replace: bool,
    profile: Option<&'a str>,
    model: Option<&'a str>,
    background: Option<u16>,
}

const WORKBENCH_PORT: u16 = 3101;

fn workbench_port(args: &[&str]) -> Result<u16> {
    match args {
        [] => Ok(WORKBENCH_PORT),
        ["--port", value] => parse_port(value),
        _ => bail!("Expected optional --port PORT"),
    }
}

fn parse_port(value: &str) -> Result<u16> {
    let port = value.parse().context("Invalid port")?;
    ensure!(port != 0, "Enter the workbench's listening port");
    Ok(port)
}

impl<'a> AnalysisOptions<'a> {
    fn parse(mut args: &[&'a str]) -> Result<Self> {
        let mut options = Self::default();
        let mut background = false;
        let mut port = None;
        while !args.is_empty() {
            args = match args {
                ["-r", rest @ ..] if !options.replace => {
                    options.replace = true;
                    rest
                }
                ["--provider", value, rest @ ..] if options.profile.is_none() => {
                    options.profile = Some(value);
                    rest
                }
                ["--model", value, rest @ ..] if options.model.is_none() => {
                    options.model = Some(value);
                    rest
                }
                ["--background", rest @ ..] if !background => {
                    background = true;
                    rest
                }
                ["--port", value, rest @ ..] if port.is_none() => {
                    port = Some(parse_port(value)?);
                    rest
                }
                _ => bail!("Invalid analysis options"),
            };
        }
        ensure!(background || port.is_none(), "--port requires --background");
        options.background = background.then_some(port.unwrap_or(WORKBENCH_PORT));
        Ok(options)
    }
}
