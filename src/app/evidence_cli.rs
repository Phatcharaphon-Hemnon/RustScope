use super::cli::clean;
use crate::evidence;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{self, Write},
};

const CHECK_HELP: &str = "Usage: rustscope check --bundle FILE [--format text|json]
       [--mode standard|hardcore] [--local-model MODEL]
       [--fail-on fail|incomplete] [--min-severity LEVEL] [--junit FILE]

Use --local-model with hardcore mode for advisory review.
LEVEL is informational, low, medium, high, or critical. A minimum severity alone enables the fail gate.
Exit 0 means completed, 1 means the gate triggered, and 2 means an error.";
const DIFF_HELP: &str = "Usage: rustscope diff BEFORE AFTER [--format text|json]";
const NEXT_HELP: &str = "Usage: rustscope next RESULT [--id CHECK_ID] [--format text|json]";
const BUNDLE_HELP: &str =
    "Usage: rustscope bundle --manifest FILE [--evidence FILE]... [--output FILE]

Evidence files contain an observation array or an object with an observations array.
The generated bundle goes to stdout when --output is omitted.";
const VIZ_HELP: &str = "Usage: rustscope viz [RESULT] [--baseline FILE] [--port PORT] [--no-open]";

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
                _ => unreachable!("dispatched evidence command"),
            }
        );
        return Ok(0);
    }
    match command {
        "check" => check(args).await,
        "diff" => diff(args).map(|()| 0),
        "next" => next(args).map(|()| 0),
        "bundle" => bundle(args).map(|()| 0),
        "viz" => viz(args).await.map(|()| 0),
        _ => unreachable!("dispatched evidence command"),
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

fn severity(value: &str) -> Option<u8> {
    match value {
        "informational" | "info" => Some(0),
        "low" => Some(1),
        "medium" => Some(2),
        "high" => Some(3),
        "critical" => Some(4),
        _ => None,
    }
}

fn gate(result: &Value, fail_on: Option<&str>, minimum: Option<&str>) -> Result<Value> {
    let fail_on = fail_on.or_else(|| minimum.map(|_| "fail"));
    ensure!(
        matches!(fail_on, None | Some("fail" | "incomplete")),
        "Gate must be fail or incomplete"
    );
    let minimum_rank = minimum
        .map(|level| severity(level).context("Invalid minimum severity. See --help."))
        .transpose()?;
    let checks = result["checks"].as_array().context("Missing checks")?;
    let mut triggers = Vec::new();
    let mut unknown_severity_ids = Vec::new();
    let mut evaluated = 0;
    for check in checks {
        let verdict = check["verdict"].as_str().context("Missing check verdict")?;
        if matches!(verdict, "pass" | "fail") {
            evaluated += 1;
        }
        let rank = check["severity"]
            .as_str()
            .and_then(|value| severity(&value.to_ascii_lowercase()));
        if rank.is_none() {
            unknown_severity_ids.push(&check["id"]);
        }
        let reason = match (verdict, fail_on, minimum_rank, rank) {
            ("insufficient_evidence", Some("incomplete"), ..) => "insufficient_evidence",
            (_, _, Some(_), None) => "unknown_severity",
            ("fail", Some(_), None, _) => "failed_check",
            ("fail", Some(_), Some(minimum), Some(rank)) if rank >= minimum => "failed_check",
            _ => continue,
        };
        triggers.push(json!({"check_id": check["id"], "reason": reason}));
    }
    if fail_on == Some("incomplete") && evaluated == 0 {
        triggers.push(json!({"check_id": null, "reason": "zero_evaluated_controls"}));
    }
    Ok(json!({
        "fail_on": fail_on,
        "min_severity": minimum,
        "triggered": !triggers.is_empty(),
        "triggers": triggers,
        "unknown_severity_ids": unknown_severity_ids,
    }))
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
        &[],
        0..=0,
    )?;
    let path = options.get("--bundle").context("Missing --bundle FILE")?;
    let as_json = options.json()?;
    let hardcore = match options.get("--mode").unwrap_or("standard") {
        "standard" => false,
        "hardcore" => true,
        _ => bail!("Mode must be standard or hardcore"),
    };
    let model = options.get("--local-model");
    ensure!(
        hardcore || model.is_none(),
        "--local-model requires --mode hardcore"
    );
    let junit_output = options.get("--junit");
    ensure!(
        junit_output.is_none_or(|output| !same_path(path, output)),
        "--junit must differ from the input bundle"
    );
    let mut result = evidence::check(&read_json(path)?, hardcore)?;
    let gate = gate(
        &result,
        options.get("--fail-on"),
        options.get("--min-severity"),
    )?;
    let triggered = gate["triggered"] == true;
    if let Some(model) = model {
        super::review::advise(&mut result, model).await;
    }
    result["gate"] = gate;
    if let Some(output) = junit_output {
        write_file(output, junit(&result)?.as_bytes())?;
    }
    if as_json {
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
            safe_field(&check["verdict"]),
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
        "{} passed · {} failed · {} insufficient evidence",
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
    if result["mode"] == "hardcore" {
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

fn xml(value: &Value) -> String {
    safe_field(value)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
        .replace(['\u{fffe}', '\u{ffff}'], " ")
}

fn junit(result: &Value) -> Result<String> {
    use std::fmt::Write;

    let checks = result["checks"].as_array().context("Missing checks")?;
    let counts = &result["coverage"]["total"];
    let mut report = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuite name=\"RustScope\" tests=\"{}\" failures=\"{}\" skipped=\"{}\" errors=\"0\">\n",
        checks.len(),
        counts["fail"],
        counts["insufficient_evidence"]
    );
    for check in checks {
        write!(
            report,
            "  <testcase classname=\"{}\" name=\"{}\"",
            xml(&check["rule_id"]),
            xml(&check["id"])
        )?;
        match check["verdict"].as_str() {
            Some("fail") => writeln!(
                report,
                "><failure message=\"{}\">{}</failure></testcase>",
                xml(&check["reason"]),
                xml(&check["fix"])
            )?,
            Some("insufficient_evidence") => writeln!(
                report,
                "><skipped message=\"{}\"/></testcase>",
                xml(&check["reason"])
            )?,
            _ => writeln!(report, "/>")?,
        }
    }
    report.push_str("</testsuite>\n");
    Ok(report)
}

fn diff(args: &[&str]) -> Result<()> {
    let options = Options::parse(args, &["--format"], &[], 2..=2)?;
    let as_json = options.json()?;
    let result = evidence::diff(&read_json(options.files[0])?, &read_json(options.files[1])?)?;
    if as_json {
        return json_output(&result, io::stdout().lock());
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{} / {} / build {} → {}",
        safe_field(&result["project"]),
        safe_field(&result["environment"]),
        safe_field(&result["before_build_id"]),
        safe_field(&result["after_build_id"])
    )?;
    for change in result["changes"].as_array().into_iter().flatten() {
        writeln!(
            out,
            "{} · {} · {}",
            safe_field(&change["id"]),
            safe_field(&change["status"]),
            safe_field(&change["reason"])
        )?;
    }
    out.flush()?;
    Ok(())
}

fn next(args: &[&str]) -> Result<()> {
    let options = Options::parse(args, &["--format", "--id"], &[], 1..=1)?;
    let as_json = options.json()?;
    let mut actions = evidence::next(&read_json(options.files[0])?)?;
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
            "{} · {}\n  {}",
            safe_field(&action["action"]),
            ids,
            safe_field(&action["change"])
        )?;
    }
    out.flush()?;
    Ok(())
}

fn bundle(args: &[&str]) -> Result<()> {
    let options = Options::parse(args, &["--manifest", "--evidence", "--output"], &[], 0..=0)?;
    let path = options
        .get("--manifest")
        .context("Missing --manifest FILE")?;
    let mut manifest = read_json(path)?;
    let observations = manifest
        .as_object_mut()
        .context("Manifest must be a JSON object")?
        .entry("observations")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .context("Manifest observations must be an array")?;
    let sources = options
        .values
        .get("--evidence")
        .map_or(&[][..], Vec::as_slice);
    for source in sources {
        let mut file = read_json(source)?;
        if file.is_object() {
            file = file["observations"].take();
        }
        observations.append(
            file.as_array_mut()
                .with_context(|| format!("Missing observations array in {}", clean(source)))?,
        );
    }
    evidence::check(&manifest, false)?;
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
        .unwrap_or("0")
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
