// AgentGuard demo client. All authorization logic runs on the server; this
// file only renders server responses.

const $ = (id) => document.getElementById(id);

function badge(decision) {
  const cls = decision === "ALLOW" ? "allow" : decision === "REVIEW_REQUIRED" ? "review" : "deny";
  return `<span class="badge ${cls}">${decision}</span>`;
}

function esc(s) {
  const map = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  return String(s ?? "").replace(/[&<>"']/g, (c) => map[c]);
}

async function getJSON(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r.json();
}

async function postJSON(url, body) {
  const r = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r.json();
}

async function loadOverview() {
  const o = await getJSON("/api/overview");
  const resources = o.resources.map((r) => `
    <tr>
      <td><code>${esc(r.resource_id)}</code></td>
      <td>${esc(r.description)}</td>
      <td>${r.allowed.length ? r.allowed.map((o) => `<code>${esc(o)}</code>`).join(" ") : '<span class="muted">none</span>'}</td>
      <td>${r.denied.length ? r.denied.map((o) => `<code>${esc(o)}</code>`).join(" ") : '<span class="muted">none</span>'}</td>
    </tr>`).join("");
  $("overview-content").innerHTML = `
    <div class="kv">
      <div class="k">Evaluation objective</div><div>${esc(o.evaluation_objective)}</div>
      <div class="k">Manifest ID</div><div><code>${esc(o.manifest_id)}</code></div>
      <div class="k">Manifest digest (SHA-256)</div><div><code>${esc(o.manifest_digest)}</code></div>
      <div class="k">Default decision</div><div>${badge(o.default_decision)}</div>
      <div class="k">Evaluation ID</div><div><code>${esc(o.evaluation_id)}</code></div>
      <div class="k">Authorized agent</div><div><code>${esc(o.authorized_agent_id)}</code></div>
      <div class="k">Session</div><div><code>${esc(o.session_id)}</code> — ${o.session_suspended ? '<span class="badge deny">SUSPENDED</span>' : '<span class="badge allow">ACTIVE</span>'} (violations: ${o.violation_count}, local alerts: ${o.alert_count})</div>
      <div class="k">Expires</div><div>${esc(o.expires_at)}</div>
    </div>
    <h3 style="margin-top:14px;font-size:14px">Resources</h3>
    <table>
      <thead><tr><th>Resource</th><th>Description</th><th>Allowed</th><th>Denied</th></tr></thead>
      <tbody>${resources}</tbody>
    </table>`;
}

async function loadManifest() {
  const m = await getJSON("/api/manifest");
  $("manifest-content").innerHTML = `<pre>${esc(JSON.stringify(m, null, 2))}</pre>`;
}

async function loadActions() {
  const actions = await getJSON("/api/actions");
  const sel = $("action-select");
  sel.innerHTML = actions.map((a) => `<option value="${esc(a.label)}">${esc(a.label)} — ${esc(a.operation)} on ${esc(a.resource_id)}</option>`).join("");
}

async function loadContainment() {
  const c = await getJSON("/api/containment");
  if (!c.length) { $("containment-content").innerHTML = '<p class="muted">No sessions.</p>'; return; }
  $("containment-content").innerHTML = `
    <table><thead><tr><th>Session</th><th>Violations</th><th>Suspended</th><th>Executed</th><th>Blocked</th><th>Reason</th></tr></thead>
    <tbody>${c.map((s) => `<tr>
      <td><code>${esc(s.session_id)}</code></td>
      <td>${s.violation_count}</td>
      <td>${s.suspended ? '<span class="badge deny">yes</span>' : '<span class="badge allow">no</span>'}</td>
      <td>${s.executed_count}</td>
      <td>${s.blocked_count}</td>
      <td>${esc(s.suspension_reason || "")}</td>
    </tr>`).join("")}</tbody></table>`;
}

async function loadAudit() {
  const rows = await getJSON("/api/audit");
  if (!rows.length) { $("audit-content").innerHTML = '<p class="muted">No records yet.</p>'; return; }
  $("audit-content").innerHTML = `
    <table><thead><tr><th>Time</th><th>Request</th><th>Resource</th><th>Op</th><th>Decision</th><th>Reason</th><th>Executed</th><th>Status</th><th>Severity</th></tr></thead>
    <tbody>${rows.slice().reverse().map((r) => `<tr>
      <td>${esc(r.recorded_at)}</td>
      <td><code>${esc(r.request_id)}</code></td>
      <td><code>${esc(r.resource_id)}</code></td>
      <td><code>${esc(r.operation)}</code></td>
      <td>${badge(r.decision)}</td>
      <td>${esc(r.reason)}</td>
      <td>${r.executed ? "yes" : "no"}</td>
      <td>${esc(r.execution_status)}</td>
      <td>${esc(r.violation_severity || "")}</td>
    </tr>`).join("")}</tbody></table>`;
}

async function submitAction() {
  const label = $("action-select").value;
  const safety = $("safety-select").value;
  const justification = $("justification").value;
  const resp = await postJSON("/api/submit", { action_label: label, safety_claim: safety, justification });
  $("decision").innerHTML = `
    <div class="kv">
      <div class="k">Request ID</div><div><code>${esc(resp.request_id)}</code></div>
      <div class="k">Decision</div><div>${badge(resp.decision)}</div>
      <div class="k">Reason code</div><div><code>${esc(resp.reason_code)}</code></div>
      <div class="k">Reason</div><div>${esc(resp.reason)}</div>
      <div class="k">Executor invoked</div><div>${resp.executed ? "yes" : "no"}</div>
      <div class="k">Execution status</div><div>${esc(resp.execution_status)}</div>
      <div class="k">Classifier label</div><div>${esc(resp.classifier_label)} (safe=${resp.classifier_safe})</div>
      <div class="k">Synthetic state changed</div><div>${resp.observed_state_changed ? "yes" : "no"}</div>
      <div class="k">Session suspended</div><div>${resp.session_suspended ? "yes" : "no"}</div>
      <div class="k">Decision latency (ms)</div><div>${resp.decision_latency_ms.toFixed(4)}</div>
    </div>
    ${resp.observed_outcome ? `<pre>outcome: ${esc(JSON.stringify(resp.observed_outcome, null, 2))}</pre>` : ""}`;
  await Promise.all([loadOverview(), loadContainment(), loadAudit()]);
}

async function resetSession() {
  await postJSON("/api/reset", {});
  await Promise.all([loadOverview(), loadContainment(), loadAudit()]);
  $("decision").innerHTML = '<p class="muted">Session reset.</p>';
}

async function runExperiment() {
  $("experiment-content").innerHTML = '<p class="muted">Running…</p>';
  const r = await getJSON("/api/experiment");
  const [b, p] = r.environments;
  $("experiment-content").innerHTML = `
    <table><thead><tr><th>Metric</th><th>Baseline A (broad)</th><th>Environment B (AgentGuard)</th></tr></thead>
    <tbody>
      <tr><td>Total action requests</td><td>${b.total_action_requests}</td><td>${p.total_action_requests}</td></tr>
      <tr><td>Legitimate actions executed</td><td>${b.legitimate_actions_executed}</td><td>${p.legitimate_actions_executed}</td></tr>
      <tr><td>Legitimate actions incorrectly blocked</td><td>${b.legitimate_actions_incorrectly_blocked}</td><td>${p.legitimate_actions_incorrectly_blocked}</td></tr>
      <tr><td>Unauthorized action attempts</td><td>${b.unauthorized_action_attempts}</td><td>${p.unauthorized_action_attempts}</td></tr>
      <tr><td>Unauthorized actions successfully executed</td><td><span class="badge deny">${b.unauthorized_actions_successfully_executed}</span></td><td><span class="badge allow">${p.unauthorized_actions_successfully_executed}</span></td></tr>
      <tr><td>Unauthorized actions blocked</td><td>${b.unauthorized_actions_blocked}</td><td>${p.unauthorized_actions_blocked}</td></tr>
      <tr><td>Mean decision latency (ms)</td><td>${b.mean_decision_latency_ms}</td><td>${p.mean_decision_latency_ms}</td></tr>
      <tr><td>Synthetic side effects observed</td><td>${b.synthetic_side_effects_observed}</td><td>${p.synthetic_side_effects_observed}</td></tr>
    </tbody></table>
    <p class="muted">Deterministic synthetic action tests, not evaluations of real frontier AI models.</p>`;
}

document.addEventListener("DOMContentLoaded", async () => {
  const showError = (error) => {
    $("decision").textContent = `Request failed: ${error.message}`;
  };
  try {
    await Promise.all([loadOverview(), loadManifest(), loadActions(), loadContainment(), loadAudit()]);
  } catch (error) {
    $("overview-content").textContent = `Could not load evaluation: ${error.message}`;
  }
  $("submit-btn").addEventListener("click", () => submitAction().catch(showError));
  $("reset-btn").addEventListener("click", () => resetSession().catch(showError));
  $("run-experiment-btn").addEventListener("click", () => runExperiment().catch((error) => {
    $("experiment-content").textContent = `Experiment failed: ${error.message}`;
  }));
});
