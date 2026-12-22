"use strict";

const view = document.querySelector("#view");
const sidebar = document.querySelector("#sidebar");
const status = document.querySelector("#status");
const theme = document.querySelector("#theme");
let workspace;
let projectId = "";
let reportId = "";
let activeJob;

function element(tag, text, className) {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = text;
  if (className) el.className = className;
  return el;
}

function say(message, error = false) {
  status.textContent = message;
  status.hidden = !message;
  status.classList.toggle("error", error);
}

async function api(action, fields = {}) {
  const headers = {"Content-Type": "application/json"};
  const proof = sessionStorage.getItem("rustscope-session");
  if (proof) headers["X-RustScope-Session"] = proof;
  const response = await fetch("/api", {
    method: "POST",
    headers,
    body: JSON.stringify({action, ...fields}),
    credentials: "same-origin"
  });
  if (!response.ok) {
    const message = (await response.json().catch(() => ({}))).error;
    const error = new Error(message || "The request failed.");
    error.status = response.status;
    throw error;
  }
  return response.json();
}

function handle(error) {
  if (error.status === 401 && workspace) signIn();
  say(error.message, true);
}

function button(text, callback, primary = false) {
  const el = element("button", text, primary ? "primary" : "");
  el.type = "button";
  el.addEventListener("click", async () => {
    el.disabled = true;
    try {
      say("");
      await callback();
    } catch (error) { handle(error); }
    finally { el.disabled = false; }
  });
  return el;
}

function section(title, parent = view) {
  const panel = element("section", undefined, "panel");
  panel.append(element("h2", title));
  parent.append(panel);
  return panel;
}

function field(parent, label, input) {
  const wrapper = element("label", label);
  wrapper.append(input);
  parent.append(wrapper);
  return input;
}

function input(type = "text", value = "") {
  const el = element("input");
  el.type = type;
  el.value = value;
  return el;
}

function select(options, value = "") {
  const el = element("select");
  for (const [id, name] of options) {
    const option = element("option", name);
    option.value = id;
    el.append(option);
  }
  if (options.some(([id]) => id === value)) el.value = value;
  return el;
}

function form(panel, label, submit) {
  const el = element("form");
  const action = button(label, async () => {
    if (el.reportValidity()) await submit();
  }, true);
  el.addEventListener("submit", event => {
    event.preventDefault();
    action.click();
  });
  panel.append(el, action);
  return el;
}

function signIn() {
  workspace = undefined;
  sessionStorage.removeItem("rustscope-session");
  sidebar.hidden = true;
  document.body.classList.remove("signed-in");
  view.replaceChildren(document.querySelector("#login").content.cloneNode(true));
  const form = view.querySelector("form");
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (window.frameElement?.inert) return;
    const submit = form.querySelector("button");
    const values = Object.fromEntries(new FormData(form));
    submit.disabled = true;
    form.elements.password.value = "";
    try {
      const session = await api("login", values);
      sessionStorage.setItem("rustscope-session", session.session_proof);
      await refresh();
    } catch (error) { handle(error); }
    finally { submit.disabled = false; }
  });
}

async function refresh() {
  workspace = await api("dashboard");
  sidebar.hidden = false;
  document.body.classList.add("signed-in");
  say("");
  await render();
}

function openReport(project, report) {
  projectId = project;
  reportId = report;
  if (location.hash === "#reports") render().catch(handle);
  else location.hash = "#reports";
}

function dashboard() {
  const primary = workspace.profiles.find(profile => profile.is_default)?.settings;
  const grid = element("div", undefined, "grid");
  for (const [label, value] of [
    ["Accessible projects", workspace.projects.length], ["Saved reports", workspace.reports],
    ["Supported OWASP categories", workspace.supported_categories.length],
    ["Default provider", primary?.provider ?? "None"], ["Selected model", primary?.model ?? "None"]
  ]) {
    const card = section(label, grid);
    card.append(element("strong", value, "metric"));
  }
  view.append(grid);
  const scope = section("OWASP Top 10:2025 assessment scope");
  scope.append(element("p", "Results reflect the evidence recorded in each report."));
  const categories = element("ul");
  for (const {id, title} of workspace.supported_categories) {
    categories.append(element("li", `${id} — ${title}`));
  }
  scope.append(categories);
  const recent = section("Recent AI analysis");
  if (!workspace.recent.length) recent.append(element("p", "No saved analysis yet.", "muted"));
  for (const [project, report, time] of workspace.recent) {
    const row = element("div", undefined, "row");
    row.append(button(`${project} · ${report}`, () => openReport(project, report)),
      element("small", new Date(time * 1000).toLocaleString()));
    recent.append(row);
  }
}

function projectField(parent) {
  const selectProject = field(parent, "Project", select(
    workspace.projects.map(([id, name]) => [id, name]), projectId));
  projectId = selectProject.value;
  selectProject.addEventListener("change", () => {
    projectId = selectProject.value;
    reportId = "";
    render().catch(handle);
  });
  return selectProject;
}

async function projects() {
  const create = section("Create a project");
  const add = form(create, "Create project", async () => {
    await api("create", {project: project.value.trim()});
    projectId = project.value.trim();
    reportId = "";
    await refresh();
  });
  const project = field(add, "Project ID", input());
  project.required = true;
  if (!workspace.projects.length) return;
  projectField(view);
  const id = projectId;
  const data = await api("project", {project: id});
  if (id !== projectId || location.hash !== "#projects") return;
  const owner = workspace.projects.find(([key]) => key === id)[2] === "owner";
  if (owner) {
    const panel = section("Project settings");
    const rename = form(panel, "Save name", async () => {
      await api("rename", {project: id, name: name.value});
      await refresh();
    });
    const name = field(rename, "Display name", input("text", workspace.projects.find(([key]) => key === id)[1]));
    name.required = true;
    const importer = section("Import a JSON report");
    const upload = form(importer, "Import report", async () => {
      const file = reportFile.files[0];
      if (!file || file.size > 2 * 1024 * 1024) throw new Error("Choose a JSON file of up to 2 MiB.");
      const data = JSON.parse(await file.text());
      const result = await api("import", {project: id, data});
      openReport(id, result.report);
    });
    const reportFile = field(upload, "Report file", input("file"));
    reportFile.required = true;
    reportFile.accept = ".json,application/json";
    if (typeof window.parent.currentAssessment === "function") {
      importer.append(button("Share current workbench run", async () => {
        const assessment = window.parent.currentAssessment();
        if (!assessment) throw new Error("Select a completed run in the workbench first.");
        const name = workspace.projects.find(([key]) => key === id)[1];
        if (!window.confirm(`Share build ${assessment.build_id} with all members of ${name}?`)) return;
        const result = await api("import", {project: id, data: assessment});
        openReport(id, result.report);
      }));
    }
  }
  const membership = section("Members");
  for (const [user, role] of data.members) {
    const row = element("div", undefined, "row");
    row.append(element("p", `${user} · ${role}`));
    if (owner && role !== "owner") row.append(button("Remove", async () => {
      if (!window.confirm(`Remove ${user} from this project?`)) return;
      await api("remove_member", {project: id, user});
      await render();
    }));
    membership.append(row);
  }
  if (owner) {
    const edit = form(membership, "Save permission", async () => {
      await api("member", {project: id, user: account.value.trim(), role: role.value});
      await render();
    });
    const account = field(edit, "Existing account", input());
    account.required = true;
    const role = field(edit, "Role", select([["viewer", "Viewer"], ["reviewer", "Reviewer"]]));
  }
  const history = section("Report history");
  if (!data.history.length) history.append(element("p", "No reports yet.", "muted"));
  const entries = element("div", undefined, "row");
  history.append(entries);
  const append = rows => {
    for (const [, row] of rows) entries.append(button(row.replaceAll("\t", " · "),
      () => openReport(id, row.split("\t")[0])));
  };
  append(data.history);
  loadMore(history, id, data.next, append);

}

function loadMore(parent, project, next, append) {
  if (next === null || next === undefined) return;
  const more = button("Load more reports", async () => {
    const page = await api("project", {project, offset: next});
    append(page.history);
    next = page.next;
    if (next === null) more.remove();
  });
  parent.append(more);
}

function download(filename, contents, type) {
  const url = URL.createObjectURL(new Blob([contents], {type}));
  const link = element("a");
  link.href = url;
  link.download = filename.replace(/[^a-z0-9_.-]/gi, "_");
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 5_000);
}

function textExport(value, depth = 0) {
  if (value === null) return "";
  if (typeof value !== "object") return String(value);
  return Object.entries(value).map(([key, item]) => {
    const label = Array.isArray(value) ? String(Number(key) + 1) : key.replaceAll("_", " ");
    return "\n" + "  ".repeat(depth) + label + ": " + textExport(item, depth + 1);
  }).join("");
}

function renderAssessment(data) {
  const {assessment} = data;
  const panel = section("Assessment checks");
  panel.append(element("p", `${assessment.project} · ${assessment.environment} · Build ${assessment.build_id}`, "muted"));
  const actions = element("div", undefined, "row");
  if (typeof window.parent.openAssessment === "function") {
    actions.append(button("Open in workbench", () => window.parent.openAssessment(assessment)));
  }
  actions.append(button("Download assessment JSON", () => download(
    data.report_id + "-assessment.json", JSON.stringify(assessment, null, 2), "application/json")));
  panel.append(actions);
  const scroll = element("div", undefined, "table-scroll");
  scroll.tabIndex = 0;
  scroll.setAttribute("role", "region");
  scroll.setAttribute("aria-label", "Assessment checks table");
  const table = element("table");
  const columns = ["Check ID", "Resource", "Verdict", "Severity", "Reason", "Expected", "Observed",
    "Evidence references", "Source", "Remediation", "Verification"];
  const header = element("tr");
  for (const column of columns) {
    const cell = element("th", column);
    cell.scope = "col";
    header.append(cell);
  }
  table.createTHead().append(header);
  const rows = table.createTBody();
  for (const check of assessment.checks ?? []) {
    const row = rows.insertRow();
    for (const value of [check.id, check.resource,
      check.verdict === "insufficient_evidence" ? "Not assessed" : check.verdict,
      check.severity, check.reason, check.expected, check.observed,
      check.evidence_refs?.join(", "), check.location, check.fix, check.verify]) {
      row.append(element("td", value && typeof value === "object" ? JSON.stringify(value) : value ?? ""));
    }
  }
  scroll.append(table);
  panel.append(scroll);
}

function renderReport(data) {
  const recorded = section(data.title || `Report ${data.report_id}`);
  const actions = element("div", undefined, "row");
  actions.append(
    button("Export text", () => download(data.report_id + ".txt", textExport(data).trim() + "\n", "text/plain")),
    button("Export JSON", () => download(data.report_id + ".json", JSON.stringify(data, null, 2), "application/json")),
    button("AI Analysis", () => { location.hash = "#analysis"; })
  );
  recorded.append(actions);
  if (data.assessment) renderAssessment(data);
  if (data.coverage) {
    const coverage = data.coverage;
    recorded.append(element("p", `${coverage.findings_with_evidence}/${coverage.recorded_findings} findings have supporting evidence · ${coverage.findings_with_recorded_severity} have recorded severity`, "muted"));
    recorded.append(element("p", `${coverage.in_scope_findings} findings eligible for scoped analysis`, "muted"));
    if (coverage.out_of_scope_findings) {
      recorded.append(element("p", `${coverage.out_of_scope_findings} out-of-scope findings retained in the report`, "muted"));
    }
  }
  if (data.http_responses?.length) {
    const evidence = section("Recorded HTTP responses");
    for (const response of data.http_responses) {
      const details = element("details");
      details.append(element("summary", `HTTP ${response.status}`), element("pre", textExport(response.headers || {}).trim()));
      evidence.append(details);
    }
  }
  const findings = section("Recorded findings");
  const rows = data.existing_findings ?? data.deterministic_findings ?? [];
  const category = field(findings, "Filter recorded findings", select([
    ["all", "All recorded findings"],
    ...workspace.supported_categories.map(({id, title}) => [id, `${id} — ${title}`]),
    ["unclassified", "Unclassified"],
    ["out_of_scope", "Out of scope"]
  ]));
  const matchesCategory = row => category.value === "all" ||
    category.value === row.assessment_scope ||
    (row.assessment_scope === "in_scope" && category.value === row.owasp_category);
  const results = element("div");
  findings.append(results);
  function drawFindings() {
    results.replaceChildren();
    const filtered = rows.filter(matchesCategory);
    if (!filtered.length) results.append(element("p", "No matching findings in this section.", "muted"));
    for (const row of filtered) {
      const group = element("article", undefined, "panel");
      const recordedStatus = row.recorded_severity ?? row.outcome ?? "Unknown";
      const assessment = row.assessment_scope === "out_of_scope" ? "Out of scope"
        : row.assessment_scope === "in_scope" ? row.owasp_category : "Unclassified";
      group.append(element("h3", row.title ?? row.rule),
        element("span", `${assessment} · Recorded ${recordedStatus}`, "badge"),
        element("pre", row.supporting_evidence || row.observed || "No supporting evidence recorded."));
      results.append(group);
    }
  }
  category.addEventListener("change", drawFindings);
  drawFindings();
  if (data.recorded_entries?.length) {
    const archive = section("Archived responses");
    const responses = element("pre");
    archive.append(responses);
    function drawResponses() {
      responses.textContent = textExport(data.recorded_entries.map(entry => {
        if (!entry.Reviewed) return entry;
        const reviewed = entry.Reviewed;
        const recorded = (reviewed.deterministic_findings ?? []).filter(matchesCategory)
          .map(row => row.assessment_scope === "out_of_scope"
            ? {...row, assessment_scope: "Out of scope"} : row);
        return {Reviewed: {...reviewed, deterministic_findings: recorded}};
      })).trim();
    }
    category.addEventListener("change", drawResponses);
    drawResponses();
  }
  if (data.reviewer_decisions?.length) {
    const review = section("Reviewer decisions");
    review.append(element("pre", textExport(data.reviewer_decisions).trim()));
  }
  const result = section("AI-generated guidance");
  const analysis = data.analysis?.ai_guidance ?? data.ai_guidance;
  if (!analysis) result.append(element("p", "No guidance saved.", "muted"));
  else {
    result.append(element("p", `${analysis.provider} · ${analysis.model} · ${new Date(analysis.generated_at * 1000).toLocaleString()}`, "muted"));
    if (analysis.historical) result.append(element("p", "Historical guidance from before the scope change.", "muted"));
    if (analysis.guidance) {
      result.append(element("p", analysis.guidance.executive_summary));
      for (const advice of analysis.guidance.findings) {
        const recorded = (data.analysis?.existing_findings ?? rows)[advice.finding - 1];
        const label = recorded?.assessment_scope === "out_of_scope"
          ? "Out of scope · Historical guidance"
          : recorded?.assessment_scope === "unclassified" ? "Unclassified · Historical guidance"
          : recorded?.remediation_priority ?? "untriaged";
        result.append(element("h3", `Finding ${advice.finding} · ${label}`),
          element("p", advice.risk_explanation), element("p", advice.recommended_remediation));
      }
      result.append(element("p", analysis.guidance.limitations, "muted"));
    } else result.append(element("pre", textExport(analysis.items).trim()));
  }
  if (data.limitations) result.append(element("p", data.limitations, "muted"));
}

async function reports(analyze = false) {
  if (analyze) {
    const panel = section("Analysis jobs");
    const jobs = element("ul");
    async function loadJobs() {
      const items = await api("jobs");
      jobs.replaceChildren();
      if (!items.length) jobs.append(element("li", "No recent analysis jobs."));
      for (const job of items) {
        const row = element("li");
        row.append(element("span", `${job.project} · ${job.report} · ${job.phase} `));
        const ref = element("code", job.id);
        row.append(ref);
        if (job.error) row.append(element("p", job.error, "error"));
        if (job.phase === "pending" || job.phase === "running") {
          row.append(button("Cancel", async () => {
            await api("cancel_job", {id: job.id});
            await loadJobs();
          }));
        }
        jobs.append(row);
      }
    }
    panel.append(button("Refresh jobs", loadJobs), jobs);
    loadJobs().catch(handle);
  }
  if (!workspace.projects.length) {
    view.append(element("p", "Create a project and import a report first."));
    return;
  }
  projectField(view);
  const project = projectId;
  const page = location.hash;
  const data = await api("project", {project});
  if (project !== projectId || location.hash !== page) return;
  const reports = data.history.map(([, row]) => [row.split("\t")[0], row.replaceAll("\t", " · ")]);
  if (!reports.length) {
    view.append(element("p", "This project has no reports."));
    return;
  }
  if (reportId && !reports.some(([id]) => id === reportId)) reports.unshift([reportId, reportId]);
  const report = field(view, "Report", select(reports, reportId));
  loadMore(view, project, data.next, rows => {
    for (const [, row] of rows) {
      const id = row.split("\t")[0];
      if ([...report.options].some(option => option.value === id)) continue;
      const option = element("option", row.replaceAll("\t", " · "));
      option.value = id;
      report.append(option);
    }
  });
  reportId = report.value;
  report.addEventListener("change", () => {
    reportId = report.value;
    render().catch(handle);
  });
  const id = reportId;
  const saved = await api("report", {project, report: id});
  if (project !== projectId || id !== reportId || location.hash !== page) return;
  const hasGuidance = !!(saved.ai_guidance || saved.analysis?.ai_guidance);
  const owner = workspace.projects.find(([key]) => key === project)[2] === "owner";
  if (analyze && saved.coverage?.in_scope_findings === 0) {
    view.append(element("p", "No recorded findings are eligible for guidance in the current scope."));
  } else if (analyze && owner && workspace.profiles.length) {
    const panel = section("Generate guidance");
    if (activeJob?.project === project && activeJob.report === id) {
      panel.append(button("Cancel analysis", () => api("cancel_job", {id: activeJob.id})));
    }
    const form = element("div", undefined, "stack");
    const profile = field(form, "Provider profile", select(
      workspace.profiles.map(profile => [profile.name, `${profile.name} · ${profile.settings.provider}`]),
      workspace.profiles.find(profile => profile.is_default)?.name));
    const model = field(form, "Model ID", input());
    const destination = element("p", undefined, "muted");
    function config() { return workspace.profiles.find(item => item.name === profile.value).settings; }
    function showProfile() {
      const settings = config();
      model.value = settings.model;
      destination.textContent = `Destination: ${settings.endpoint}. RustScope sends finding numbers, recorded severities, categories, and approved catalog descriptions.`;
    }
    profile.addEventListener("change", showProfile);
    showProfile();
    const modelList = element("datalist");
    modelList.id = "analysis-models";
    model.setAttribute("list", modelList.id);
    form.append(modelList, button("Discover models", async () => {
      const result = await api("models", {name: profile.value});
      modelList.replaceChildren(...result.models.map(name => {
        const option = element("option");
        option.value = name;
        return option;
      }));
      say("Model list loaded. Select a model or enter its ID.");
    }), destination, button(hasGuidance ? "Regenerate guidance" : "Generate guidance", async () => {
      const settings = config();
      if (!window.confirm(`Send normalized findings to ${settings.endpoint} using ${model.value || settings.model}?`)) return;
      say("Generating guidance…");
      const result = await api("analyze", {project, report: id, profile: profile.value, model: model.value || settings.model,
        destination: settings.endpoint, regenerate: hasGuidance, background: true});
      if (!result.job) {
        await refresh();
        return;
      }
      if (activeJob?.id === result.job) return;
      const job = {id: result.job, project, report: id};
      activeJob = job;
      const cancel = button("Cancel analysis", () => api("cancel_job", {id: job.id}));
      panel.append(cancel);
      try {
        for (;;) {
          const progress = await api("job", {id: job.id});
          if (progress.phase === "failed") throw new Error(progress.error || "Analysis failed.");
          if (progress.phase === "cancelled") {
            say("Analysis cancelled. Saved guidance is unchanged.");
            return;
          }
          if (progress.phase === "completed") break;
          say(progress.phase === "pending" ? "Analysis queued…" :
            `Generating guidance · ${Math.round(progress.duration_ms / 1000)}s` +
              (progress.received_bytes ? ` · ${progress.received_bytes.toLocaleString()} bytes received` : ""));
          await new Promise(resolve => setTimeout(resolve, 500));
        }
      } finally {
        cancel.remove();
        if (activeJob === job) activeJob = undefined;
      }
      if (project === projectId && id === reportId && location.hash === page) await refresh();
      say("Guidance saved.");
    }, true));
    panel.append(form);
  } else if (analyze) {
    view.append(element("p", owner ? "Add a profile in LLM Settings to generate guidance." : "Only the project owner can generate guidance."));
  }
  renderReport(saved);
}

function providerEditor(parent, profile) {
  const panel = section(profile ? `Edit ${profile.name}` : "Add a provider profile", parent);
  const settings = profile?.settings;
  const edit = form(panel, "Save profile", async () => {
    const credential = secret.value || null;
    secret.value = "";
    await api("save_profile", {
      name: name.value.trim(), key: credential, edit: !!profile,
      settings: {provider: provider.value, model: model.value.trim(), endpoint: endpoint.value.trim(),
        timeout_seconds: Number(timeout.value), max_output_tokens: Number(tokens.value),
        temperature: temperature.value === "" ? null : Number(temperature.value)}
    });
    await refresh();
    say("Profile saved.");
  });
  const name = field(edit, "Profile name", input("text", profile?.name ?? ""));
  name.readOnly = !!profile;
  name.required = true;
  const provider = field(edit, "Provider", select(workspace.providers.map(({id}) => [id, id]), settings?.provider));
  const defaultEndpoint = () => workspace.providers.find(({id}) => id === provider.value)?.endpoint ?? "";
  const endpoint = field(edit, "API base URL", input("url", settings?.endpoint ?? defaultEndpoint()));
  const model = field(edit, "Model ID", input("text", settings?.model ?? ""));
  const secret = field(edit, profile?.has_key ? "API key (leave blank to keep it for the same endpoint)" : "API key", input("password"));
  secret.autocomplete = "new-password";
  const limits = element("div", undefined, "grid");
  edit.append(limits);
  const timeout = field(limits, "Timeout in seconds", input("number", settings?.timeout_seconds ?? 45));
  const tokens = field(limits, "Maximum output tokens", input("number", settings?.max_output_tokens ?? 4096));
  const temperature = field(limits, "Temperature (optional)", input("number", settings?.temperature ?? ""));
  temperature.step = "any";
  model.required = endpoint.required = timeout.required = tokens.required = true;
  provider.addEventListener("change", () => { endpoint.value = defaultEndpoint(); });
  if (profile) {
    const list = element("datalist");
    list.id = "provider-models";
    model.setAttribute("list", list.id);
    edit.append(list, button("Discover models for saved endpoint", async () => {
      const result = await api("models", {name: profile.name});
      list.replaceChildren(...result.models.map(name => {
        const option = element("option");
        option.value = name;
        return option;
      }));
      say("Model list loaded. Select a model or enter its ID.");
      model.focus();
      }));
  }
}

function providers() {
  const cards = element("div", undefined, "grid");
  const editor = element("div");
  view.append(cards, editor);
  for (const profile of workspace.profiles) {
    const panel = section(profile.name, cards);
    panel.append(element("p", `${profile.settings.provider} · ${profile.settings.model}`, "muted"));
    const controls = element("div", undefined, "row");
    controls.append(button("Edit", () => {
      editor.replaceChildren();
      providerEditor(editor, profile);
      editor.querySelector("select").focus();
    }), button("Test", async () => {
      await api("models", {name: profile.name, test: true});
      say("Connected. The selected model is listed.");
    }), button("Remove", async () => {
      if (!window.confirm(`Remove profile ${profile.name}?`)) return;
      await api("remove_profile", {name: profile.name});
      await refresh();
    }));
    if (profile.is_default) panel.append(element("p", "Default profile", "badge"));
    else controls.append(button("Set default", async () => {
      await api("use_profile", {name: profile.name});
      await refresh();
    }));
    panel.append(controls);
  }
  providerEditor(editor);
}

function account() {
  const panel = section("Signed-in account");
  panel.append(element("p", workspace.user), button("Performance metrics", async () => {
    const metrics = await api("metrics");
    const panel = section("Performance metrics");
    panel.append(element("pre", textExport(metrics).trim()));
  }), button("Sign out", async () => {
    await api("logout");
    projectId = reportId = "";
    say("");
    signIn();
  }));
}

const pages = {
  dashboard: ["Dashboard", dashboard], projects: ["Projects", projects],
  reports: ["Reports", () => reports()], analysis: ["AI Analysis", () => reports(true)],
  providers: ["LLM Settings", providers], account: ["Account Settings", account]
};

async function render() {
  if (!workspace) return;
  const requested = location.hash.slice(1);
  const page = Object.hasOwn(pages, requested) ? requested : "dashboard";
  for (const link of sidebar.querySelectorAll("nav a")) {
    if (link.hash === "#" + page) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  view.replaceChildren(element("h1", pages[page][0]));
  await pages[page][1]();
}

function applyTheme(value) {
  if (value === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = value;
}
theme.value = localStorage.getItem("rustscope-theme") || "system";
applyTheme(theme.value);
theme.addEventListener("change", () => {
  localStorage.setItem("rustscope-theme", theme.value);
  applyTheme(theme.value);
});
window.addEventListener("hashchange", () => render().catch(handle));
window.addEventListener("message", event => {
  if (event.origin === location.origin && event.source === window.parent &&
    event.data === "refresh-projects" && workspace) refresh().catch(handle);
});
if (sessionStorage.getItem("rustscope-session")) {
  refresh().catch(error => { if (error.status === 401) signIn(); else handle(error); });
} else signIn();
