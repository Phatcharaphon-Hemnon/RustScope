const categoryNames = {
  A01:'Broken access control', A02:'Security misconfiguration',
  A04:'Cryptographic failures', A05:'Injection',
  A07:'Authentication failures', A09:'Security logging and alerting failures',
};
const policyStates = {
  observed:'Recorded', enforced:'Enforcement header', report_only:'Report only',
  absent:'Absent', unavailable:'Unavailable', malformed:'Unreadable or unsupported',
  conflicting:'Conflicting values',
};
const policyReasons = {
  unrecognized_field_syntax:'The header could not be read as a supported policy.',
  unrecognized_policy_syntax:'At least one policy could not be read.',
  unrecognized_csp_syntax:'The framing summary includes an unreadable CSP header.',
  multiple_field_or_directive_values:'More than one value was supplied.',
  duplicate_directive_in_policy:'A policy contains a repeated directive.',
  duplicate_csp_directive:'A CSP header contains a repeated directive.',
  multiple_x_frame_options_fields:'Multiple X-Frame-Options fields were supplied.',
  unrecognized_x_frame_options:'The X-Frame-Options value could not be read.',
  public_and_private_cache_directives:'The response includes both public and private directives.',
};
const comparisonReasons = {
  scope_changed:'Project or environment changed.',
  evidence_source_changed:'The evidence source changed.',
  rule_version_changed:'The rule version changed.',
  effective_policy_changed:'The expected policy changed.',
  endpoint_changed:'The endpoint changed.',
  response_context_missing:'A capture lacks comparable response information.',
  response_status_changed:'The HTTP status changed.',
  response_kind_changed:'The response kind or media type changed.',
  no_failure:'The current check passed and the baseline recorded no failure.',
  no_baseline_failure:'The baseline has no failure for this control.',
  failure_persists:'The current evidence still fails the control.',
  fresh_evidence_satisfies_policy:'Fresh evidence satisfies the same policy.',
  candidate_control_missing:'This control is missing from the latest run.',
  candidate_insufficient_evidence:'The latest run lacks enough evidence for this control.',
  fresh_evidence_required:'A newer observation is required.',
  control_not_declared_in_report:'This report does not declare the control.',
};
function evidenceSource(source, result) {
  if (source === 'url') return 'HTTPS capture';
  return result?.source?.kind === 'https_url' && result.source.origin == null
    ? 'Application evidence required' : 'Application evidence';
}
const textAction = (title, callback) => button(title, callback, {className:'text-action'});
const controlTitle = check => controlDefinition(check.rule_id)?.[0] || check.rule_id;
const displayReason = reason => comparisonReasons[reason] || label(reason);
const changeBadge = change => chip(change.trend === 'regression' ? 'regressed' : change.status);
const displayNumber = value => typeof value === 'number' ? value.toLocaleString() : label(value);

const failureImpact = {
  'A01-01':'A permission mismatch can block legitimate access or expose a restricted route.',
  'A02-02':'Browsers may stop requiring HTTPS sooner than the policy allows.',
  'A04-04':'A weak transport policy can expose data in transit.',
  'A04-URL':'Clients cannot confirm the identity of the HTTPS endpoint.',
  'A05-01':'Unbound input can change the meaning of a SQL query.',
  'A07-07':'Weak session cookie settings can expose a session or keep it active too long.',
  'A07-URL':'A browser may send a cookie without Secure over an unencrypted connection.',
  'A09-01':'Missing or incorrect audit events can make a sign-in hard to trace.',
};
const notRecorded = 'Not recorded in this report.';

function findingExplanation(check, result) {
  if (!check.reason) return notRecorded;
  if (check.reason === 'stale_capture' && check.rule_id === 'A09-01' && result.build_id) {
    return `The audit evidence belongs to another build or revision. Collect a fresh sign-in audit for build ${result.build_id}.`;
  }
  if (check.reason === 'policy_violation') return `${controlTitle(check)} did not meet the recorded policy.`;
  return displayReason(check.reason);
}

function changeExplanation(change, result) {
  if (change.reason === 'candidate_insufficient_evidence' && change.after?.reason) {
    return findingExplanation(change.after, result);
  }
  return change.reason ? displayReason(change.reason) : notRecorded;
}

function disclosure(title, ...content) {
  const details = el('details', undefined, {className:'flow'});
  details.append(el('summary', title), ...content);
  return details;
}

function renderScope(data) {
  const summary = byId('scope-rows');
  const overview = byId('overview-coverage');
  const checks = new Map(array(data?.result?.checks).map(check => [check.id, check]));
  const rows = array(data?.coverage?.rows);
  const controls = row => array(row.check_ids).map(id => checks.get(id)).filter(Boolean);
  const find = (check, title) => textAction(title || controlTitle(check), () => openFinding(check.id));
  const categoryName = row => {
    const code = row.category.split(':')[0];
    return categoryNames[code] ? `${code} · ${categoryNames[code]}` : code;
  };
  const overviewRows = rows.flatMap(row => controls(row).map(check => ({
    key:check.id, category:categoryName(row), title:controlTitle(check),
    resource:row.source === 'url' ? undefined : check.resource,
    source:evidenceSource(row.source, data.result), verdict:label(check.verdict), onOpen:() => openFinding(check.id),
  })));
  window.renderCoverageTable(overview, overviewRows);
  const included = new Set(rows.filter(row => array(row.check_ids).length).map(row => row.category.split(':')[0]));
  const outside = Object.keys(categoryNames).filter(code => !included.has(code));
  const notice = byId('outside-report');
  notice.replaceChildren();
  notice.hidden = !included.size || !outside.length;
  if (!notice.hidden) {
    const names = outside.map(code => categoryName({category:code}));
    notice.append(textAction('Outside this report · ' + names.join(', '), () => go('coverage')));
  }
  if (!rows.length) {
    summary.replaceChildren(el('p', 'No assessment coverage is available.', {className:'muted'}));
    return;
  }
  summary.replaceChildren(table(['Category', 'Source', 'Verdict', 'Evidence and next step'],
    rows.map(row => {
      const links = el('div', undefined, {className:'row'});
      links.append(...controls(row).map(check => find(check)));
      const missing = array(row.missing);
      const evidence = el('div', undefined, {className:'flow'});
      if (links.children.length) evidence.append(links);
      if (missing.length) evidence.append(el('p', missing.map(displayReason).join(' ')));
      if (row.next_step || (row.source === 'application' && missing.length)) {
        const step = el('p', row.next_step || '');
        if (row.source === 'application' && missing.length) step.append(' ', el('a', 'CI example', {
          href:'https://github.com/Phatcharaphon-Hemnon/RustScope/blob/main/examples/demo-app/run.py',
          target:'_blank', rel:'noopener noreferrer', className:'text-action',
        }));
        evidence.append(disclosure(missing.length ? 'Evidence to collect' : 'Verification step', step));
      }
      return [categoryName(row), evidenceSource(row.source, data.result), chip(row.verdict), evidence];
    })));
}

function renderSite(data) {
  const site = byId('policy-results');
  const source = data?.result?.source;
  if (source?.kind !== 'https_url') {
    site.replaceChildren(el('p', 'This report has no HTTPS capture.', {className:'muted'}));
    return;
  }
  const context = obj(source.context);
  const cert = obj(context.certificate);
  const response = context.status ?? source.status_code;
  const mediaLabels = {html:'HTML', json:'JSON', error:'Error response', redirect:'Redirect', other:'Other', unknown:'Unknown'};
  const factText = (name, value) => {
    if (value == null) return 'Unknown';
    if (typeof value === 'boolean') return value ? 'Yes' : 'No';
    if (Array.isArray(value)) return value.length ? value.join(', ') : 'None';
    if (name.endsWith('_seconds')) return `${displayNumber(value)} seconds`;
    return displayNumber(value);
  };
  const contextRows = [
    ['Origin', source.origin || data.result.project],
    ['HTTP status', response ?? 'No HTTPS response'],
    ['Response kind', mediaLabels[context.kind] || 'Unknown'],
    ['Media type', mediaLabels[context.media_kind] || 'Unknown'],
    ['Certificate expiry', Number.isFinite(cert.expires_at_unix)
      ? new Date(cert.expires_at_unix * 1000).toUTCString() : 'Unknown'],
    ['Days remaining at capture', cert.days_remaining ?? 'Unknown'],
  ];
  if (cert.advisory === 'expiring_soon')
    contextRows.push(['Certificate advisory', 'Fewer than 30 days remaining at capture']);
  const names = {hsts:'HSTS',csp:'Content-Security-Policy',framing:'Framing',
    nosniff:'X-Content-Type-Options',permissions_policy:'Permissions-Policy',
    referrer_policy:'Referrer-Policy',cache_control:'Cache-Control',cookies:'Cookies'};
  const fields = {
    max_age_seconds:'Maximum age', shared_max_age_seconds:'Shared cache maximum age',
    include_subdomains:'Include subdomains', http_only_count:'HttpOnly cookies',
    set_cookie_count:'Set-Cookie fields', secure_count:'Cookies with Secure',
    explicit_same_site_count:'Cookies with explicit SameSite',
    same_site_none_without_secure_count:'SameSite=None without Secure',
    unreadable_count:'Unreadable fields', enforced_count:'Enforcement policies',
    enforced_directives:'Enforcement directives', report_only_count:'Report-only policies',
    report_only_directives:'Report-only directives', x_frame_options:'X-Frame-Options',
    enforced_frame_ancestors:'Enforcement frame-ancestors',
    report_only_frame_ancestors:'Report-only frame-ancestors',
  };
  const policyRows = Object.entries(obj(source.policies)).map(([name, entry]) => {
    const facts = Object.entries(obj(entry.facts));
    const reason = policyReasons[entry.reason] ||
      (!['observed', 'enforced', 'report_only', 'absent'].includes(entry.state) ? label(entry.reason) : '');
    const state = el('div', policyStates[entry.state] || label(entry.state));
    if (reason) state.append(el('p', reason, {className:'muted'}));
    const recorded = facts.length ? disclosure('Show facts', table(['Fact', 'Value'],
      facts.map(([key, value]) => [fields[key] || label(key), factText(key, value)]))) : '—';
    return [names[name] || label(name), state, recorded];
  });
  site.replaceChildren(table(['Capture detail','Observed'], contextRows),
    el('h3', 'Response policies'),
    policyRows.length ? table(['Policy','State','Observed facts'], policyRows)
      : el('p', 'Policy details are unavailable for this capture.', {className:'muted'}));
}

function deltaUnit(delta, count) {
  if (delta.unit !== 'cookies') return delta.unit;
  return count === 1 ? 'cookie with Secure' : 'cookies with Secure';
}

function renderDeltas(data) {
  const target = byId('deltas');
  const changes = array(data?.diff?.changes).filter(change =>
    change.trend || change.status !== 'unchanged' || (change.delta && change.delta.before !== change.delta.after));
  if (!changes.length) {
    target.replaceChildren();
    return;
  }
  target.replaceChildren(table(['Control', 'Before', 'After', 'Change'], changes.map(change => {
    const check = change.after || change.before;
    const value = side => {
      if (!change[side]) return 'No evidence';
      const record = el('div');
      const measure = change.delta?.[side];
      if (typeof measure === 'number') record.append(el('div', `${displayNumber(measure)} ${deltaUnit(change.delta, measure)}`));
      record.append(chip(change[side].verdict));
      return record;
    };
    const outcome = el('div');
    outcome.append(changeBadge(change));
    if (change.status === 'not_comparable') outcome.append(el('p', changeExplanation(change, data.result), {className:'muted'}));
    return [textAction(controlTitle(check), () => openFinding(check.id)), value('before'), value('after'), outcome];
  })));
}

let timelineRequest = 0;
async function renderTimeline(offset = 0) {
  const target = byId('timeline-list');
  target.classList.add('flow');
  const selected = ui.data;
  const request = ++timelineRequest;
  if (!selected?.id) {
    target.replaceChildren(el('p', selected?.result ? 'Save this assessment to view its timeline.'
      : 'No saved runs yet.', {className:'muted'}));
    return;
  }
  target.replaceChildren(el('p', 'Loading timeline…', {className:'muted'}));
  const canApply = () => request === timelineRequest && selected.id === ui.data?.id;
  try {
    const data = await action('timeline', {id:selected.id, offset});
    if (!canApply()) return;
    const entries = array(data.runs);
    target.replaceChildren();
    if (data.error) target.append(el('p', data.error.message, {className:'error'}));
    if (!entries.length) {
      target.append(el('p', 'No captures are available on this page.', {className:'muted'}));
      return;
    }
    for (const run of entries) {
      const section = el('section', undefined, {className:'flow'});
      const time = Number.isFinite(run.captured_at) ? new Date(run.captured_at).toLocaleString() : '';
      const title = run.kind === 'capture' ? 'HTTPS capture' : `Build ${short(run.build_id)}`;
      const header = el('div', undefined, {className:'row spread'});
      header.append(el('h3', [title, time].filter(Boolean).join(' · ')));
      header.append(run.id === selected.id ? el('span', 'Current run', {className:'muted'})
        : textAction('Open run', () => openReport(`run:${run.id}`)));
      const pending = array(run.pending).length;
      section.append(header, el('p', `${pending} unresolved ${pending === 1 ? 'failure' : 'failures'}`));
      const significant = array(run.changes).filter(change => change.status !== 'unchanged');
      if (significant.length) section.append(table(['Control', 'Change', 'Reason'],
        significant.map(change => [controlTitle(change.after || change.before),
          changeBadge(change), changeExplanation(change, run)])));
      target.append(section);
    }
    const nav = el('div', undefined, {className:'row'});
    if (offset > 0) nav.append(textAction('Newer runs', () => renderTimeline(Math.max(0, offset - 50))));
    if (Number.isInteger(data.next_offset))
      nav.append(textAction('Older runs', () => renderTimeline(data.next_offset)));
    if (nav.children.length) target.append(nav);
  } catch (error) {
    if (canApply()) target.replaceChildren(el('p', error.message, {className:'error'}));
  }
}
