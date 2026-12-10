(() => {
  "use strict";
  const form = document.getElementById("check-form");
  const input = document.getElementById("domain");
  const button = document.getElementById("submit");
  const statusEl = document.getElementById("status");
  const reportEl = document.getElementById("report");
  let lastReport = null;

  // ---- Theme: "system" (default, follows prefers-color-scheme), "light" or "dark"
  const themeButtons = document.querySelectorAll("[data-theme-choice]");
  function applyTheme(choice) {
    const root = document.documentElement;
    if (choice === "light" || choice === "dark") root.dataset.theme = choice;
    else { delete root.dataset.theme; choice = "system"; }
    themeButtons.forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.themeChoice === choice)));
    try {
      if (choice === "system") localStorage.removeItem("theme");
      else localStorage.setItem("theme", choice);
    } catch (e) { /* storage unavailable – theme still applies for this page view */ }
  }
  themeButtons.forEach((b) => b.addEventListener("click", () => applyTheme(b.dataset.themeChoice)));
  applyTheme(document.documentElement.dataset.theme || "system");

  const LABEL = { pass: "Pass", warn: "Warning", fail: "Fail", info: "Info" };
  const ICON = { pass: "✓", warn: "!", fail: "✕", info: "i" };

  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function setStatus(html, kind = "") {
    statusEl.className = "status " + kind;
    statusEl.innerHTML = html;
    statusEl.hidden = !html;
  }

  function refsHtml(refs) {
    if (!refs || !refs.length) return "";
    return `<ul class="refs">${refs.map((r) =>
      `<li><a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.title)}</a></li>`).join("")}</ul>`;
  }

  function badge(status) {
    return `<span class="badge ${status}" title="${LABEL[status]}"><span aria-hidden="true">${ICON[status]}</span>` +
      `<span class="visually-hidden">${LABEL[status]}</span></span>`;
  }

  function resultRow(r) {
    const details = r.details && r.details.length
      ? `<ul class="details">${r.details.map((d) => `<li>${esc(d)}</li>`).join("")}</ul>` : "";
    const fix = r.recommendation
      ? `<div class="fix"><strong>How to fix:</strong> ${esc(r.recommendation)}</div>` : "";
    return `<tr class="row ${r.status}" data-status="${r.status}">
      <td class="st">${badge(r.status)}</td>
      <th scope="row" class="name">${esc(r.title)}</th>
      <td class="info"><p class="summary">${esc(r.summary)}</p>${details}${fix}${refsHtml(r.references)}</td>
    </tr>`;
  }

  function categoryHtml(cat) {
    const counts = { pass: 0, warn: 0, fail: 0, info: 0 };
    cat.results.forEach((r) => counts[r.status]++);
    const worst = counts.fail ? "fail" : counts.warn ? "warn" : "pass";
    const chips = ["fail", "warn", "pass", "info"].filter((s) => counts[s])
      .map((s) => `<span class="chip ${s}">${counts[s]} ${LABEL[s].toLowerCase()}</span>`).join("");
    return `<details class="category ${worst}" open id="cat-${esc(cat.key)}">
      <summary><span class="cat-name">${esc(cat.name)}</span><span class="cat-desc">${esc(cat.description)}</span>
        <span class="chips">${chips}</span></summary>
      <div class="table-wrap"><table>
        <thead><tr><th class="st">Status</th><th>Test</th><th>Information</th></tr></thead>
        <tbody>${cat.results.map(resultRow).join("")}</tbody>
      </table></div>
    </details>`;
  }

  function recommendationsHtml(recs) {
    if (!recs.length) {
      return `<section class="recs good"><h2>Recommendations</h2><p>No problems found – nice work!</p></section>`;
    }
    return `<section class="recs"><h2>Recommendations <small>${recs.length} item(s), most severe first</small></h2>
      <ol>${recs.map((r) => `<li class="${r.status}">${badge(r.status)}
        <div><p class="rec-title"><span class="rec-cat">${esc(r.category)}</span> ${esc(r.title)}</p>
        <p class="rec-sum">${esc(r.summary)}</p>
        <p class="rec-fix">${esc(r.recommendation)}</p>${refsHtml(r.references)}</div></li>`).join("")}</ol></section>`;
  }

  function render(rep) {
    lastReport = rep;
    const s = rep.summary;
    const when = new Date(rep.generated_at).toLocaleString();
    const notes = (rep.notes || []).map((n) => `<p class="note">${esc(n)}</p>`).join("");
    reportEl.innerHTML = `
      <section class="overview">
        <div class="grade g-${esc(s.grade)}" aria-label="Grade ${esc(s.grade)}">${esc(s.grade)}<small>${s.score}/100</small></div>
        <div class="ov-text">
          <h1>Report for <span class="dom">${esc(rep.domain)}</span></h1>
          <p class="meta">Generated ${esc(when)} in ${(rep.duration_ms / 1000).toFixed(1)} s${rep.cached ? " (cached)" : ""}</p>
          <div class="counts">
            <span class="chip fail">${s.fail} failed</span><span class="chip warn">${s.warn} warnings</span>
            <span class="chip pass">${s.pass} passed</span><span class="chip info">${s.info} info</span>
          </div>
          <div class="actions">
            <label class="toggle"><input type="checkbox" id="problems-only"> Show problems only</label>
            <button type="button" class="secondary" id="rerun">Re-run</button>
            <button type="button" class="secondary" id="download">Download JSON</button>
            <button type="button" class="secondary" id="print">Print</button>
          </div>
        </div>
      </section>
      ${notes}
      ${recommendationsHtml(rep.recommendations)}
      <nav class="toc">${rep.categories.map((c) => `<a href="#cat-${esc(c.key)}">${esc(c.name)}</a>`).join("")}</nav>
      ${rep.categories.map(categoryHtml).join("")}`;
    reportEl.hidden = false;

    document.getElementById("problems-only").addEventListener("change", (e) => {
      reportEl.classList.toggle("problems-only", e.target.checked);
    });
    document.getElementById("rerun").addEventListener("click", () => check(rep.domain, true));
    document.getElementById("print").addEventListener("click", () => window.print());
    document.getElementById("download").addEventListener("click", () => {
      const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `dns-report-${lastReport.domain}.json`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    });
  }

  async function check(domain, refresh = false) {
    domain = domain.trim();
    if (!domain) return;
    button.disabled = true;
    reportEl.hidden = true;
    setStatus(`<span class="spinner" aria-hidden="true"></span> Checking <strong>${esc(domain)}</strong> – querying root, TLD and authoritative servers and testing mail servers. This usually takes 5–20 seconds…`, "loading");
    try {
      const url = `/api/check?domain=${encodeURIComponent(domain)}${refresh ? "&refresh=true" : ""}`;
      const res = await fetch(url);
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || `Request failed (${res.status})`);
      setStatus("");
      render(data);
      const path = `/report/${encodeURIComponent(data.domain)}`;
      if (location.pathname !== path) history.pushState({ domain: data.domain }, "", path);
      document.title = `${data.domain} – DNS Checker report`;
      input.value = data.domain;
    } catch (err) {
      setStatus(esc(err.message), "error");
    } finally {
      button.disabled = false;
    }
  }

  form.addEventListener("submit", (e) => { e.preventDefault(); check(input.value); });
  window.addEventListener("popstate", () => {
    const m = location.pathname.match(/^\/report\/(.+)$/);
    if (m) { input.value = decodeURIComponent(m[1]); check(input.value); }
    else { reportEl.hidden = true; setStatus(""); input.value = ""; }
  });
  if (input.value) check(input.value);
})();
