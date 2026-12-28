use super::{cli::clean, export, report_history as history, workbench};
use crate::evidence;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{self, Write},
};

const CHECK_HELP: &str = "Usage: rustscope check HTTPS_URL [--bundle FILE] [--format text|json]
       rustscope check --bundle FILE [--format text|json]
       [--mode standard|hardcore] [--local-model MODEL]
       [--include-run-id]
       [--fail-on fail|incomplete] [--min-severity LEVEL] [--junit FILE] [--save] [--use-policy]

HTTPS assessment: use only an authorized URL.
One HTTPS request checks certificate validation, HSTS and the Secure flag on cookies returned here.
Redirects are not followed. Other response policy observations are supplemental and do not affect verdicts.
Access control, SQL binding and audit logs require application evidence.
Add --bundle FILE for the same deployment or omit the URL to check the bundle offline.
With --format json, --include-run-id adds the saved run ID or null for an unsaved check.

Use --local-model with hardcore mode for advisory review.
LEVEL is informational, low, medium, high, or critical. A minimum severity alone enables the fail gate.
Exit 0 means completed, 1 means the gate triggered, and 2 means an error.";
const DIFF_HELP: &str = "Usage: rustscope diff BEFORE AFTER [--format text|json]";
const NEXT_HELP: &str = "Usage: rustscope next RESULT [--id CHECK_ID] [--format text|json]";
const BUNDLE_HELP: &str =
    "Usage: rustscope bundle --manifest FILE [--evidence FILE]... [--output FILE]

Evidence files contain an observation array or an object with an observations array.
The generated bundle goes to stdout when --output is omitted.";
const VIZ_HELP: &str = "Usage: rustscope viz [RESULT] [--baseline FILE] [--port PORT] [--no-open]
Without RESULT, open the latest saved HTTPS check.";

pub(super) async fn run(command: &str, args: &[&str]) -> Result<i32> {
    if matches!(args, ["--help" | "-h"]) {
        println!(
            "{}",
            match command {
                "check" => CHECK_HELP,
                "diff" => DIFF_HELP,
                "next" => NEXT_HELP,
                "bundle" => BUNDLE_HELP,
                "viz" => VIZ_HELP,
                _ => {
                    workbench::print_help();
                    return Ok(0);
                }
            }
        );
        return Ok(0);
    }
    match command {
        "check" => check(args).await,
        "diff" => diff(args).await.map(|()| 0),
        "next" => next(args).await.map(|()| 0),
        "bundle" => bundle(args).map(|()| 0),
        "viz" => viz(args).await.map(|()| 0),
        _ => local(command, args).await.map(|()| 0),
    }
}

#[derive(Default)]
struct Options<'a> {
    values: BTreeMap<&'a str, Vec<&'a str>>,
    files: Vec<&'a str>,
}

impl<'a> Options<'a> {
    fn parse(
        args: &[&'a str],
        value_flags: &[&str],
        switch_flags: &[&str],
        allowed_files: std::ops::RangeInclusive<usize>,
    ) -> Result<Self> {
        let mut options = Self::default();
        let mut args = args.iter().copied();
        while let Some(arg) = args.next() {
            if arg == "--" {
                options.files.extend(args);
                break;
            }
            if !arg.starts_with('-') {
                options.files.push(arg);
                continue;
            }
            ensure!(
                !options.values.contains_key(arg) || arg == "--evidence",
                "Duplicate option {arg}"
            );
            if value_flags.contains(&arg) {
                let value = args
                    .next()
                    .filter(|value| !value.is_empty() && !value.starts_with("--"))
                    .with_context(|| format!("Missing value for {arg}"))?;
                options.values.entry(arg).or_default().push(value);
            } else if switch_flags.contains(&arg) {
                options.values.insert(arg, Vec::new());
            } else {
                bail!("Unknown option {}", clean(arg));
            }
        }
        ensure!(
            allowed_files.contains(&options.files.len()),
            "Invalid number of positional arguments. See --help."
        );
        Ok(options)
    }

    fn get(&self, key: &str) -> Option<&'a str> {
        self.values.get(key)?.first().copied()
    }

    fn json(&self) -> Result<bool> {
        match self.get("--format").unwrap_or("text") {
            "text" => Ok(false),
            "json" => Ok(true),
            _ => bail!("Format must be text or json"),
        }
    }
}

fn read_json(path: &str) -> Result<Value> {
    let bytes = std::fs::read(path).with_context(|| format!("Read {}", clean(path)))?;
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes);
    serde_json::from_slice(bytes).with_context(|| format!("Parse JSON in {}", clean(path)))
}

fn json_output(value: &Value, mut output: impl Write) -> Result<()> {
    serde_json::to_writer_pretty(&mut output, value)?;
    writeln!(output)?;
    output.flush()?;
    Ok(())
}

async fn check(args: &[&str]) -> Result<i32> {
    let options = Options::parse(
        args,
        &[
            "--bundle",
            "--format",
            "--mode",
            "--local-model",
            "--fail-on",
            "--min-severity",
            "--junit",
        ],
        &["--save", "--use-policy", "--include-run-id"],
        0..=1,
    )?;
    let path = options.get("--bundle");
    let url = options.files.first().copied();
    ensure!(
        path.is_some() || url.is_some(),
        "Missing HTTPS URL or --bundle FILE"
    );
    let as_json = options.json()?;
    let include_run_id = options.values.contains_key("--include-run-id");
    ensure!(
        !include_run_id || as_json,
        "--include-run-id requires --format json"
    );
    let junit_output = options.get("--junit");
    ensure!(
        !junit_output
            .zip(path)
            .is_some_and(|(out, input)| same_path(out, input)),
        "--junit must differ from the input bundle"
    );
    let mut input = if options.values.contains_key("--use-policy") {
        workbench::policy(None).await?
    } else {
        json!({})
    };
    input["url"] = json!(url);
    input["bundle"] = path.map(read_json).transpose()?.unwrap_or_default();
    set_options(
        &mut input,
        &options,
        &["mode", "local-model", "fail-on", "min-severity"],
    );
    let (mut result, id) = workbench::assess(&input, options.values.contains_key("--save")).await?;
    let triggered = result["gate"]["triggered"] == true;
    if let Some(id) = &id {
        eprintln!("Saved {id} · rustscope viz");
    }
    if let Some(output) = junit_output {
        write_file(output, export::junit(&result)?.as_bytes())?;
    }
    if as_json {
        if include_run_id {
            result["run_id"] = json!(id);
        }
        json_output(&result, io::stdout().lock())?;
    } else {
        print_check(&result)?;
    }
    Ok(i32::from(triggered))
}

fn safe_field(value: &Value) -> String {
    clean(value.as_str().unwrap_or_default())
}

fn compact_value(value: &Value) -> String {
    let mut text = clean(&value.to_string());
    if let Some((end, _)) = text.char_indices().nth(160) {
        text.truncate(end);
        text.push('…');
    }
    text
}

fn print_field(out: &mut impl Write, label: &str, value: &Value) -> io::Result<()> {
    if let Some(value) = value.as_str().filter(|value| !value.is_empty()) {
        writeln!(out, "  {label} · {}", clean(value))?;
    }
    Ok(())
}

fn print_check(result: &Value) -> Result<()> {
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{} / {} / build {} · {} mode",
        safe_field(&result["project"]),
        safe_field(&result["environment"]),
        safe_field(&result["build_id"]),
        safe_field(&result["mode"])
    )?;
    for check in result["checks"].as_array().into_iter().flatten() {
        writeln!(
            out,
            "{} · {} · {} severity · {}",
            safe_field(&check["id"]),
            if check["verdict"] == "insufficient_evidence" {
                "Not assessed".to_owned()
            } else {
                safe_field(&check["verdict"])
            },
            safe_field(&check["severity"]),
            safe_field(&check["reason"])
        )?;
        print_field(&mut out, "Location", &check["location"])?;
        let observed = if check["observed"].is_null() {
            "Unavailable".to_owned()
        } else {
            compact_value(&check["observed"])
        };
        writeln!(out, "  Expected · {}", compact_value(&check["expected"]))?;
        writeln!(out, "  Observed · {observed}")?;
        match check["verdict"].as_str() {
            Some("fail") => print_field(&mut out, "Fix", &check["fix"])?,
            Some("insufficient_evidence") => {
                print_field(&mut out, "Capture needed", &check["artifact"])?;
                print_field(&mut out, "Producing job", &check["job"])?;
            }
            _ => continue,
        }
        print_field(&mut out, "Verify", &check["verify"])?;
    }
    let total = &result["coverage"]["total"];
    writeln!(
        out,
        "{} passed · {} failed · {} not assessed",
        total["pass"], total["fail"], total["insufficient_evidence"]
    )?;
    for id in result["gate"]["unknown_severity_ids"]
        .as_array()
        .into_iter()
        .flatten()
    {
        writeln!(out, "Unknown severity · {}", safe_field(id))?;
    }
    for trigger in result["gate"]["triggers"].as_array().into_iter().flatten() {
        writeln!(
            out,
            "Gate triggered · {} {}",
            safe_field(&trigger["reason"]),
            safe_field(&trigger["check_id"])
        )?;
    }
    if result["mode"] == "hardcore" || result["review"].is_object() {
        print_review(&mut out, result)?;
    }
    out.flush()?;
    Ok(())
}

fn print_review(out: &mut impl Write, result: &Value) -> io::Result<()> {
    if let Some(entries) = result["consistency"].as_array() {
        writeln!(out, "HARDCORE consistency · {} observations", entries.len())?;
        for entry in entries {
            writeln!(
                out,
                "{} · {}",
                safe_field(&entry["id"]),
                safe_field(&entry["reason"])
            )?;
            print_field(out, "Evidence", &entry["evidence_ref"])?;
            if entry["reason"] == "configuration_mismatch" {
                writeln!(
                    out,
                    "  HSTS max-age · configured {} s · captured {} s",
                    compact_value(&entry["configured_max_age_seconds"]),
                    compact_value(&entry["captured_max_age_seconds"])
                )?;
            }
        }
    }
    let review = &result["review"];
    if let Some(status) = review["status"].as_str() {
        writeln!(out, "Local model review (advisory) · {}", clean(status))?;
        print_field(out, "Model", &review["model"])?;
        for item in review["advice"].as_array().into_iter().flatten() {
            writeln!(
                out,
                "{} · {}",
                safe_field(&item["id"]),
                safe_field(&item["advice"])
            )?;
        }
    }
    Ok(())
}

fn write_file(path: &str, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes).with_context(|| format!("Write {}", clean(path)))
}

fn same_path(left: &str, right: &str) -> bool {
    left == right
        || std::fs::canonicalize(left)
            .ok()
            .zip(std::fs::canonicalize(right).ok())
            .is_some_and(|(left, right)| left == right)
}

async fn read_report(path: &str) -> Result<Value> {
    if matches!(path, "latest" | "previous")
        || (path.len() == 65 && path.as_bytes()[32] == b'-' && !std::path::Path::new(path).exists())
    {
        workbench::resolve(path).await
    } else {
        read_json(path).map(workbench::unpack)
    }
}

async fn diff(args: &[&str]) -> Result<()> {
    let options = Options::parse(args, &["--format"], &[], 2..=2)?;
    let as_json = options.json()?;
    let result = evidence::diff(
        &read_report(options.files[0]).await?,
        &read_report(options.files[1]).await?,
    )?;
    if as_json {
        return json_output(&result, io::stdout().lock());
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{} / {} / {} {} → {}",
        safe_field(&result["project"]),
        safe_field(&result["environment"]),
        safe_field(&result["kind"]),
        safe_field(&result["before_build_id"]),
        safe_field(&result["after_build_id"])
    )?;
    for change in result["changes"].as_array().into_iter().flatten() {
        print_change(&mut out, change, "")?;
    }
    out.flush()?;
    Ok(())
}

fn print_change(out: &mut impl Write, change: &Value, indent: &str) -> io::Result<()> {
    let status = change.get("trend").unwrap_or(&change["status"]);
    write!(
        out,
        "{indent}{} · {} · {}",
        safe_field(&change["id"]),
        safe_field(status),
        safe_field(&change["reason"])
    )?;
    let delta = &change["delta"];
    if delta.is_object() {
        write!(
            out,
            " · {} → {} {}",
            compact_value(&delta["before"]),
            compact_value(&delta["after"]),
            match delta["unit"].as_str() {
                Some("cookies") => String::from("cookies with Secure"),
                _ => safe_field(&delta["unit"]),
            }
        )?;
    }
    writeln!(out)
}

async fn next(args: &[&str]) -> Result<()> {
    let options = Options::parse(args, &["--format", "--id"], &[], 1..=1)?;
    let as_json = options.json()?;
    let mut actions = evidence::next(&read_report(options.files[0]).await?)?;
    let entries = actions.as_array_mut().context("Missing actions")?;
    if let Some(id) = options.get("--id") {
        entries.retain(|action| {
            action["check_ids"]
                .as_array()
                .is_some_and(|ids| ids.iter().any(|item| item == id))
        });
    }
    if as_json {
        return json_output(&actions, io::stdout().lock());
    }
    let mut out = io::stdout().lock();
    if entries.is_empty() {
        writeln!(out, "No matching actions.")?;
    }
    for action in entries {
        let ids = action["check_ids"]
            .as_array()
            .into_iter()
            .flatten()
            .map(safe_field)
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            out,
            "{} ({}) · {}\n  {}",
            safe_field(&action["action"]),
            safe_field(&action["basis"]),
            ids,
            safe_field(&action["change"])
        )?;
        print_field(&mut out, "Location", &action["location"])?;
        print_field(&mut out, "Verify", &action["verification"]["requires"])?;
        print_field(&mut out, "Example", &action["example"])?;
    }
    out.flush()?;
    Ok(())
}

fn bundle(args: &[&str]) -> Result<()> {
    let options = Options::parse(args, &["--manifest", "--evidence", "--output"], &[], 0..=0)?;
    let path = options
        .get("--manifest")
        .context("Missing --manifest FILE")?;
    let sources = options
        .values
        .get("--evidence")
        .map_or(&[][..], Vec::as_slice);
    let manifest = workbench::assemble(
        read_json(path)?,
        sources
            .iter()
            .map(|file| read_json(file))
            .collect::<Result<Vec<_>>>()?,
    )?;
    if let Some(output) = options.get("--output") {
        ensure!(
            !same_path(path, output) && !sources.iter().any(|source| same_path(source, output)),
            "--output must differ from the manifest and evidence inputs"
        );
        let mut bytes = Vec::new();
        json_output(&manifest, &mut bytes)?;
        write_file(output, &bytes)
    } else {
        json_output(&manifest, io::stdout().lock())
    }
}

async fn viz(args: &[&str]) -> Result<()> {
    let options = Options::parse(args, &["--baseline", "--port"], &["--no-open"], 0..=1)?;
    let result = options
        .files
        .first()
        .map(|path| read_json(path))
        .transpose()?;
    let baseline = options.get("--baseline").map(read_json).transpose()?;
    ensure!(
        baseline.is_none() || result.is_some(),
        "--baseline requires RESULT"
    );
    let port = options
        .get("--port")
        .unwrap_or("3101")
        .parse()
        .context("Invalid port")?;
    super::viz::serve(
        result,
        baseline,
        port,
        !options.values.contains_key("--no-open"),
    )
    .await
}
fn set_options(input: &mut Value, options: &Options<'_>, keys: &[&str]) {
    for key in keys {
        if let Some(value) = options.get(&format!("--{key}")) {
            input[key.replace('-', "_")] = json!(value);
        }
    }
}

async fn local(command: &str, args: &[&str]) -> Result<()> {
    let stdout = || io::stdout().lock();
    let filters = [
        "search", "verdict", "severity", "change", "decision", "rule", "status",
    ];
    match command {
        "history" => {
            let opts = Options::parse(args, &["--format", "--offset", "--search"], &[], 0..=0)?;
            let offset = opts.get("--offset").unwrap_or("0").parse()?;
            let data = if let Some(term) = opts.get("--search") {
                history::search(term, offset).await?
            } else {
                history::view(None, offset).await?
            };
            if opts.json()? {
                return json_output(
                    &json!({"history":data["history"],"total":data["total"],"error":data["error"]}),
                    stdout(),
                );
            }
            if let Some(error) = data["error"].as_str() {
                eprintln!("{}", clean(error));
            }
            for entry in data["history"].as_array().into_iter().flatten() {
                println!(
                    "{}  {} · {} · {}",
                    safe_field(&entry["id"]),
                    safe_field(&entry["project"]),
                    safe_field(&entry["environment"]),
                    safe_field(&entry["build_id"])
                );
            }
        }
        "timeline" => {
            let opts = Options::parse(args, &["--format", "--offset"], &[], 0..=1)?;

            let offset: usize = opts.get("--offset").unwrap_or("0").parse()?;

            let data = workbench::action(json!({

                "action":"timeline","id":opts.files.first(),"offset":offset,

            }))
            .await?;

            if opts.json()? {
                return json_output(&data, stdout());
            }

            if let Some(message) = data["error"]["message"].as_str() {
                eprintln!("{}", clean(message));
            }

            let mut out = stdout();
            for run in data["runs"].as_array().into_iter().flatten() {
                writeln!(
                    out,
                    "{} · {} {}",
                    safe_field(&run["id"]),
                    safe_field(&run["kind"]),
                    safe_field(&run["build_id"])
                )?;
                for change in run["changes"].as_array().into_iter().flatten() {
                    print_change(&mut out, change, "  ")?;
                }
                let pending = run["pending"].as_array().map_or(0, Vec::len);
                writeln!(out, "  {pending} unresolved failure(s)")?;
            }
            if let Some(offset) = data["next_offset"].as_u64() {
                writeln!(out, "Next page: --offset {offset}")?;
            }
        }

        "coverage" => {
            let opts = Options::parse(args, &["--format"], &[], 0..=1)?;

            let mut input = json!({"action":"coverage","id":opts.files.first()});

            if let Some(path) = opts
                .files
                .first()
                .filter(|path| std::path::Path::new(path).is_file())
            {
                input["result"] = read_json(path)?;

                input["id"] = Value::Null;
            }

            let data = workbench::action(input).await?;

            if opts.json()? {
                return json_output(&data, stdout());
            }

            for row in data["rows"].as_array().into_iter().flatten() {
                let verdict = match row["verdict"].as_str() {
                    Some("insufficient_evidence") => "Not assessed",

                    Some("pass") => "Pass",

                    _ => "Fail",
                };

                println!(
                    "{} · {} · {verdict}",
                    safe_field(&row["category"]),
                    safe_field(&row["source"])
                );

                for reason in row["missing"].as_array().into_iter().flatten() {
                    println!("  {}", safe_field(reason));
                }

                if let Some(step) = workbench::field(row, "next_step") {
                    println!("  {}", clean(step));
                }
            }
        }

        "policy" => {
            let opts = Options::parse(
                args,
                &[
                    "--format",
                    "--mode",
                    "--fail-on",
                    "--min-severity",
                    "--local-model",
                    "--export-format",
                ],
                &["--reset"],
                0..=0,
            )?;
            let mut settings = if opts.values.contains_key("--reset") {
                json!({})
            } else {
                workbench::policy(None).await?
            };
            set_options(
                &mut settings,
                &opts,
                &["mode", "fail-on", "min-severity", "local-model"],
            );
            if let Some(fmt) = opts.get("--export-format") {
                settings["format"] = json!(fmt);
            }
            opts.json()?;
            if opts.values.keys().any(|key| *key != "--format") {
                settings = workbench::policy(Some(&settings)).await?;
            }
            json_output(&settings, stdout())?;
        }
        "save" => {
            let opts = Options::parse(args, &["--format"], &[], 1..=1)?;
            let as_json = opts.json()?;
            let data =
                workbench::action(json!({"action":"save","result":read_json(opts.files[0])?}))
                    .await?;
            if as_json {
                json_output(&data, stdout())?;
            } else {
                println!("Saved {}", safe_field(&data["id"]));
            }
        }
        "review" => {
            let opts = Options::parse(
                args,
                &[
                    "--run",
                    "--decision",
                    "--rationale",
                    "--author",
                    "--review-date",
                    "--format",
                ],
                &[],
                1..=usize::MAX,
            )?;
            let as_json = opts.json()?;
            let view = history::view(opts.get("--run"), 0).await?;
            let mut input = json!({"action":"review","id":view["id"],"check_ids":opts.files});
            set_options(
                &mut input,
                &opts,
                &["decision", "rationale", "author", "review-date"],
            );
            let updated = workbench::action(input).await?;
            if as_json {
                json_output(&updated["reviews"], stdout())?;
            } else {
                println!("Recorded {} decision(s)", opts.files.len());
            }
        }
        "advise" | "report" => {
            let opts = Options::parse(
                args,
                if command == "advise" {
                    &["--format", "--local-model"]
                } else {
                    &["--format"]
                },
                &[],
                0..=1,
            )?;
            let as_json = opts.json()?;
            let id = opts.files.first().copied().unwrap_or("latest");
            let result = if command == "advise" {
                workbench::action(
                    json!({"action":"advise","id":id,"local_model":opts.get("--local-model")}),
                )
                .await?["result"]
                    .take()
            } else {
                workbench::resolve(id).await?
            };
            if as_json {
                json_output(&result, stdout())?;
            } else {
                print_check(&result)?;
            }
        }
        "export" | "findings" => {
            let mut flags = vec![
                "--format",
                "--search",
                "--verdict",
                "--severity",
                "--change",
                "--decision",
                "--rule",
                "--status",
            ];
            if command == "export" {
                flags.push("--output");
            }
            flags.push("--baseline");
            let opts = Options::parse(args, &flags, &[], 0..=1)?;
            let view =
                workbench::selected_view(opts.files.first().copied(), 0, opts.get("--baseline"))
                    .await?;
            let mut selection = json!({"filters":{}});
            set_options(&mut selection["filters"], &opts, &filters);
            let rows = export::select(&view, &selection)?;
            if command == "export" {
                let defaults = workbench::policy(None).await?;
                let fmt = opts
                    .get("--format")
                    .or_else(|| workbench::field(&defaults, "format"))
                    .unwrap_or("json");
                let text = export::render(&view, rows, fmt)?;
                if let Some(path) = opts.get("--output") {
                    write_file(path, text.as_bytes())?;
                } else {
                    stdout().write_all(text.as_bytes())?;
                }
            } else if opts.json()? {
                json_output(&Value::Array(rows), stdout())?;
            } else {
                for row in rows {
                    println!(
                        "{} · {} · {} · {} · {}",
                        safe_field(&row["id"]),
                        safe_field(&row["verdict"]),
                        safe_field(&row["status"]),
                        safe_field(&row["decision"]),
                        safe_field(&row["reason"])
                    );
                }
            }
        }
        _ => bail!("Unknown command"),
    }
    Ok(())
}
