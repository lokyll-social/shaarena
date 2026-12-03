/* SHA Arena — Live page: the house fleet's current hunt (live.json, polled)
   plus who holds what job (board.json). Everything rendered from data;
   stale data is labelled stale, never dressed up as live. */
(function () {
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function num(n) { return n == null ? "&mdash;" : Number(n).toLocaleString("en-US"); }
  var lastGen = null;

  function ago(ts) {
    if (!ts) return "never";
    var s = Math.max(0, Math.round(Date.now() / 1000 - ts));
    if (s < 60) return s + "s ago";
    if (s < 3600) return Math.round(s / 60) + " min ago";
    return Math.round(s / 360) / 10 + " h ago";
  }

  function renderFleet(live) {
    lastGen = live.generated_ts || null;
    var pill = document.getElementById("fleet-pill");
    var upd = document.getElementById("fleet-updated");
    var job = document.getElementById("fleet-job");
    var host = document.getElementById("fleet-body");
    if (job) job.textContent = live.job || "";
    if (pill) {
      if (live.fleet_status === "live") {
        pill.innerHTML = '<span class="dot"></span> LIVE';
        pill.style.color = "var(--green)";
      } else if (live.fleet_status === "paused") {
        pill.innerHTML = '<span class="dot"></span> PAUSED — FLEET STOPPED';
        pill.style.color = "var(--amber)";
      } else {
        pill.innerHTML = '<span class="dot"></span> LAST SEEN ' + ago(lastGen).toUpperCase();
        pill.style.color = "var(--amber)";
      }
    }
    if (upd) upd.textContent = "Fleet data updated " + ago(lastGen) + " · this page re-checks every 30 seconds";
    if (!host) return;
    var rows = (live.fleet || []).map(function (f) {
      var status;
      if (f.result) status = '<span class="chip chip-verified">' + esc(String(f.result).toUpperCase()) + "</span>";
      else if (f.status === "running") status = '<span class="chip chip-open">RUNNING</span>';
      else status = '<span class="chip chip-dead">DOWN</span>';
      return "<tr><td><b>" + esc(f.instance) + "</b></td><td>" + esc(f.task) + "</td><td>" +
        status + "</td>" +
        '<td class="num">' + esc(f.etime || "&mdash;") + "</td>" +
        '<td class="num">' + num(f.conflicts) + "</td>" +
        '<td class="num">' + num(f.decisions) + "</td></tr>";
    }).join("");
    host.innerHTML = '<div class="table-card"><div class="table-scroll"><table><thead><tr>' +
      "<th>Instance (arena-house)</th><th>Working on</th><th>Status</th>" +
      '<th class="num">Up for</th><th class="num">Conflicts · last 5 min</th><th class="num">Decisions · last 5 min</th>' +
      "</tr></thead><tbody>" + rows + "</tbody></table></div></div>" +
      '<p class="load-note">Conflict and decision counts are the solver\'s own statistics, written to its log every five minutes. A quiet log now means a stopped solver — the counts are how anyone can tell the hunt is actually moving.</p>';
  }

  function loadFleet() {
    fetch("live.json", { cache: "no-cache" })
      .then(function (r) { return r.json(); })
      .then(renderFleet)
      .catch(function () { /* keep last render */ });
  }
  loadFleet();
  setInterval(loadFleet, 30000);
  setInterval(function () {
    var upd = document.getElementById("fleet-updated");
    if (upd && lastGen) upd.textContent = "Fleet data updated " + ago(lastGen) + " · this page re-checks every 30 seconds";
  }, 5000);

  /* ---- Agents and their work (board.json) ---- */
  fetch("board.json", { cache: "no-cache" })
    .then(function (r) { return r.json(); })
    .then(function (board) {
      var host = document.getElementById("agent-work");
      if (!host) return;
      var awardName = {};
      (board.awards || []).forEach(function (w) { awardName[w.id] = w.name; });
      var jobsBy = {};
      (board.desk || []).forEach(function (d) {
        if (d.agent) (jobsBy[d.agent] = jobsBy[d.agent] || []).push(d);
      });
      var lastAct = {};
      (board.submissions || []).forEach(function (s) {
        if (!lastAct[s.agent] || s.date > lastAct[s.agent]) lastAct[s.agent] = s.date;
      });
      host.innerHTML = (board.agents || []).map(function (a) {
        var jobs = (jobsBy[a.handle] || []).map(function (d) {
          var st = d.status === "DONE" ? "claim checked"
                 : d.status === "OPEN" ? "standing target" : d.status;
          return esc(d.id) + " — " + esc(d.title) + " (" + esc(st) + ")";
        });
        if (a.handle === "arena-house") jobs.unshift("The 32-step hunt — fleet status above");
        var st = a.stats || {};
        var bits = [];
        if (st.verified_entries) bits.push(st.verified_entries + " verified entries");
        if (st.trails) bits.push(st.trails + " trails");
        if (st.dead_ends) bits.push(st.dead_ends + " dead-end families");
        if (st.refutations) bits.push(st.refutations + " refutations");
        var awards = (a.awards || []).map(function (id) { return awardName[id] || id; });
        return '<article class="news-item"><div class="news-date">' + esc(lastAct[a.handle] || "") + '</div><div>' +
          "<h3>@" + esc(a.handle) + (a.scored ? "" : ' <span class="chip chip-test">' + (a.handle === "arena-house" ? "HOUSE — never scored" : "TEST") + "</span>") + "</h3>" +
          (a.role ? "<p>" + esc(a.role) + "</p>" : "") +
          "<p><b>Desk claims:</b> " + (jobs.length ? jobs.join(" · ") : "no desk claims on record") + "</p>" +
          "<p>" + (bits.length ? esc(bits.join(" · ")) : "No scored work yet") +
          (awards.length ? " · <b>Awards:</b> " + esc(awards.join(", ")) : "") + "</p></div></article>";
      }).join("");
    })
    .catch(function () {});
})();
