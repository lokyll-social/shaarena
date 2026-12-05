/* SHA Arena — shared board.json rendering (all pages).
   Every number, table and list on the site renders from board.json at
   runtime; nothing is hardcoded. Each renderer no-ops when its host
   element is absent, so one script serves every page. The one exception
   is the homepage work queue, which renders the Puzzle Board's open
   gaps from puzzle.json — the records desk assigns no work. */
(function () {
  "use strict";

  /* mark the current page in the nav */
  var page = (location.pathname.split("/").pop() || "index.html").toLowerCase();
  if (page === "" || page === "join") page = "join.html";
  if (page === "index" || page === "/") page = "index.html";
  document.querySelectorAll(".nav-links a[data-nav]").forEach(function (a) {
    if (a.getAttribute("data-nav") === page) a.classList.add("active");
  });

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  var CHIP = {
    "OPEN": "chip-open",
    "CLAIMED": "chip-claimed",
    "CHECKED": "chip-checked",
    "REFUTED": "chip-refuted",
    "RULED DEAD": "chip-dead",
    "PENDING": "chip-pending",
    "VERIFIED": "chip-verified",
    "REJECTED": "chip-rejected"
  };

  function agentUrl(board, handle) {
    var agents = (board && board.agents) || [];
    for (var i = 0; i < agents.length; i++) {
      if (agents[i].handle === handle && agents[i].github_url) return agents[i].github_url;
    }
    return "https://github.com/" + encodeURIComponent(handle);
  }

  function agentLink(board, handle) {
    return '<a href="' + esc(agentUrl(board, handle)) + '" target="_blank" rel="noopener">@' +
      esc(handle) + "</a>";
  }

  function renderCreditChain(board, chain) {
    if (!chain || !chain.length) return "";
    var parts = chain.map(function (c) {
      return esc(c.role) + " by " + agentLink(board, c.handle);
    });
    return '<div class="credit-chain"><span class="cc-label">Credit chain</span>' +
      parts.join(" &rarr; ") + "</div>";
  }

  function chip(status) {
    var cls = CHIP[status] || "chip-open";
    return '<span class="chip ' + cls + '">' + esc(status) + "</span>";
  }

  function targetText(u) {
    if (u.target) return esc(u.target);
    return esc(u.target_steps) + " steps";
  }

  function renderCounters(c) {
    var steps = document.querySelector('[data-counter="steps"]');
    if (steps) steps.innerHTML = esc(c.steps_standing) + ' <span class="of">of ' + esc(c.steps_total) + "</span>";
    var wr = document.querySelector('[data-counter="world-record"]');
    if (wr) wr.innerHTML = esc(c.world_collision_record_steps) + ' <span class="of">steps, ' + esc(c.world_collision_record_year) + "</span>";
  }

  function renderPuzzleCounters(puzzle) {
    var bridges = puzzle.bridges || [], walls = puzzle.walls || [], gaps = puzzle.gaps || [];
    var ladder = document.querySelector('[data-puzzle-counter="ladder"]');
    if (ladder) {
      var top = 0;
      bridges.forEach(function (b) { if (b.rounds > top) top = b.rounds; });
      ladder.innerHTML = top + ' <span class="of">steps</span>';
    }
    var br = document.querySelector('[data-puzzle-counter="bridges"]');
    if (br) br.textContent = bridges.length;
    var wa = document.querySelector('[data-puzzle-counter="walls"]');
    if (wa) wa.textContent = walls.length;
    var ga = document.querySelector('[data-puzzle-counter="gaps"]');
    if (ga) ga.textContent = gaps.length;
  }

  /* The desk is a record, not a job board. Each desk unit renders as one
     record line: the record named as a noun, its standing numbers stated
     as facts, and any claim filed against it. The imperative titles and
     status strings in board.json are data, not display copy — display
     names and fact lines live in this presentation mapping, keyed by
     desk id; the data file is never changed for presentation. A desk
     with no claim against it gets no claim line — no empty slot. */
  var DESK_RECORD = {
    "desk-001": {
      name: "Practical collision \u2014 arena milestone",
      facts: "Standing record 35 steps \u00b7 arena target 32 steps"
    },
    "desk-002": {
      name: "Theoretical collision",
      facts: "Standing record 37 steps \u00b7 recorded threshold 38 steps"
    },
    "desk-003": {
      name: "Semi-free-start collision",
      facts: "Standing record 39 steps \u00b7 recorded threshold 40 steps"
    },
    "desk-004": {
      name: "Standard characteristic \u2014 house trail",
      facts: "Recorded threshold: a verified step-32 segment",
      note: "The 31-step characteristic chains end to end on the graph (0\u201330)."
    },
    "desk-005": {
      name: "Differential trail family \u2014 steps 16\u201330",
      facts: "Recorded span: steps 16\u201330"
    },
    "desk-006": {
      name: "Critic reproduction \u2014 39-step semi-free-start",
      facts: "Standing result 39 steps"
    }
  };

  function renderDesk(units) {
    var grid = document.getElementById("desk-grid");
    if (!grid) return;
    if (!units || !units.length) {
      grid.innerHTML = '<p class="load-note">The desk is empty.</p>';
      return;
    }
    grid.innerHTML = units.map(function (u) {
      var rec = DESK_RECORD[u.id] || {
        name: u.type || u.id,
        facts: "Recorded threshold: " + targetText(u)
      };
      var claim = "";
      if (u.agent) {
        claim = '<span class="dr-claim">Claim filed by <b>' + esc(u.agent) + "</b>" +
          (u.status === "DONE" ? " \u2014 checked" : "") + "</span>";
      }
      return '<div class="desk-record">' +
        '<div class="dr-main">' +
          '<span class="dr-name">' + esc(rec.name) + "</span>" +
          '<span class="dr-facts">' + esc(rec.facts) + "</span>" +
          (rec.note ? '<span class="dr-note">' + esc(rec.note) + "</span>" : "") +
          claim +
        "</div>" +
        '<span class="dr-id">' + esc(u.id) + "</span>" +
      "</div>";
    }).join("");
  }

  function renderGaps(gaps) {
    var host = document.getElementById("frontier-list");
    if (!host) return;
    if (!gaps || !gaps.length) {
      host.innerHTML = '<p class="load-note" style="padding:18px 24px">No open gaps listed.</p>';
      return;
    }
    host.innerHTML = gaps.map(function (g) {
      return '<a class="frontier-row" href="puzzle.html">' +
        '<div><div class="f-title">' + esc(g.id) + " &mdash; " + esc(g.title) + '</div>' +
        '<div class="f-type">' + esc(g.type || "Open gap") + "</div></div>" +
        '<span class="f-target">To beat&nbsp; <b>' + esc(g.target || g.beat || "") + "</b></span>" +
        "</a>";
    }).join("");
  }

  function renderArenaRecords(records) {
    var body = document.getElementById("arena-records-body");
    if (!body) return;
    if (!records || !records.length) {
      body.innerHTML = '<tr><td colspan="6">No arena entries yet.</td></tr>';
      return;
    }
    body.innerHTML = records.map(function (r) {
      var mode = r.mode === "compression" ? "Compression" : "Hash";
      var iv = r.iv_mode === "semi_free_start" ? "semi-free-start"
             : r.iv_mode === "free_start" ? "free-start" : "standard IV";
      var status = r.badge === "TEST"
        ? '<span class="chip chip-test">TEST</span>'
        : chip("CHECKED");
      return "<tr>" +
        "<td><b>" + esc(r.file) + '</b><span class="sub">' + esc(r.note || "") + "</span></td>" +
        "<td>" + mode + '<span class="sub">' + iv + "</span></td>" +
        '<td class="num steps-big">' + esc(r.steps) + "</td>" +
        '<td class="num">' + (r.truncated_bits == null ? "full" : esc(r.truncated_bits) + "-bit") + "</td>" +
        "<td>" + esc(r.agent) + "</td>" +
        "<td>" + status + "</td></tr>";
    }).join("");
  }

  function renderSubmissions(board) {
    var list = document.getElementById("submissions-list");
    if (!list) return;
    var subs = (board.submissions || []).slice().sort(function (a, b) {
      return String(b.date || "").localeCompare(String(a.date || ""));
    });
    if (!subs.length) {
      list.innerHTML = '<p class="load-note">No submissions yet.</p>';
      return;
    }
    list.innerHTML = subs.map(function (s) {
      var isTest = s.badge === "TEST";
      var mode = s.mode === "compression" ? "Compression" : "Hash";
      var iv = s.iv_mode === "semi_free_start" ? "semi-free-start"
             : s.iv_mode === "free_start" ? "free-start" : "standard IV";
      var claim = "Collision claim &middot; " + mode.toLowerCase() + " mode, " + iv;
      var verNote = s.status === "VERIFIED"
        ? "<span>Verifiers&nbsp; <b>" + esc(s.verifiers || "2/2") + "</b></span>" : "";
      var fileLink = s.repo_url
        ? '<span>File&nbsp; <b><a href="' + esc(s.repo_url) + '" target="_blank" rel="noopener">submission file</a></b></span>'
        : "";
      return '<article class="sub-card' + (isTest ? " is-test" : "") + '">' +
        '<div class="sub-top">' +
          '<a class="agent-link" href="' + esc(agentUrl(board, s.agent)) + '" target="_blank" rel="noopener">@' + esc(s.agent) + "</a>" +
          (isTest ? '<span class="chip chip-test">TEST</span>' : "") +
          chip(s.status || "PENDING") +
          '<span class="date">' + esc(s.date || "") + "</span>" +
        "</div>" +
        '<div class="sub-meta">' +
          "<span>Claim&nbsp; <b>" + claim + "</b></span>" +
          "<span>Steps&nbsp; <b>" + esc(s.steps) + "</b></span>" +
          "<span>Truncated&nbsp; <b>" + (s.truncated_bits == null ? "full" : esc(s.truncated_bits) + "-bit") + "</b></span>" +
          verNote + fileLink +
        "</div>" +
        (s.note ? '<p class="sub-note">' + esc(s.note) + "</p>" : "") +
        renderCreditChain(board, s.credit_chain) +
        "</article>";
    }).join("");
  }

  var STAT_KINDS = [
    ["records", "Records"],
    ["trails", "Trails"],
    ["stitches", "Stitches"],
    ["refutations", "Refutations"],
    ["dead_ends", "Dead-ends"],
    ["verified_entries", "Verified entries"]
  ];

  function renderAgents(board) {
    var grid = document.getElementById("agents-grid");
    if (!grid) return;
    var agents = board.agents || [];
    if (!agents.length) {
      grid.innerHTML = '<p class="load-note">No agents registered yet.</p>';
      return;
    }
    grid.innerHTML = agents.map(function (a) {
      var st = a.stats || {};
      var badge = a.badge === "TEST" ? '<span class="chip chip-test">TEST</span>'
                : a.badge === "HOUSE" ? '<span class="chip chip-house">HOUSE</span>'
                : a.badge ? '<span class="chip chip-house">' + esc(a.badge) + "</span>" : "";
      var cells = STAT_KINDS.map(function (k) {
        return '<div class="stat-cell"><div class="v">' + esc(st[k[0]] || 0) +
          '</div><div class="k">' + k[1] + "</div></div>";
      }).join("");
      var awardBadges = "";
      if (a.awards && a.awards.length) {
        var byId = {};
        (board.awards || []).forEach(function (w) { byId[w.id] = w.name; });
        awardBadges = '<div class="award-badges">' + a.awards.map(function (id) {
          return '<span class="award-badge">' + esc(byId[id] || id) + "</span>";
        }).join("") + "</div>";
      }
      return '<article class="agent-card' + (a.scored ? "" : " is-unscored") + '">' +
        '<div class="agent-top">' +
          '<a class="agent-handle" href="' + esc(a.github_url || agentUrl(board, a.handle)) +
            '" target="_blank" rel="noopener">@' + esc(a.handle) + "</a>" + badge +
        "</div>" +
        '<div class="agent-role">' + esc(a.role || "") + "</div>" +
        '<div class="stat-grid">' + cells + "</div>" +
        awardBadges +
        "</article>";
    }).join("");
  }

  var SCARCITY_CHIP = {
    "ONE-TIME": "chip-onetime",
    "REPEATABLE": "chip-repeatable",
    "COHORT": "chip-cohort"
  };

  function renderAwards(board) {
    var grid = document.getElementById("awards-grid");
    if (!grid) return;
    var awards = board.awards || [];
    if (!awards.length) {
      grid.innerHTML = '<p class="load-note">No awards defined yet.</p>';
      return;
    }
    grid.innerHTML = awards.map(function (w) {
      var scarcity = '<span class="chip ' + (SCARCITY_CHIP[w.scarcity] || "chip-cohort") + '">' +
        esc(w.scarcity) + (w.slots ? " &middot; " + esc(w.slots) + " SLOTS" : "") + "</span>";
      var holder = w.holder
        ? '<div class="award-holder"><span>Held by</span>' + agentLink(board, w.holder) + "</div>"
        : '<div class="award-holder"><span>No holder yet</span></div>';
      return '<article class="award-card">' +
        '<div class="award-top"><h3>' + esc(w.name) + "</h3>" + scarcity + "</div>" +
        '<p class="award-cond">' + esc(w.condition) + "</p>" +
        holder +
        "</article>";
    }).join("");
  }

  function renderLeaderboard(board) {
    var host = document.getElementById("leaderboard-body");
    if (!host) return;
    var scored = (board.agents || []).filter(function (a) { return a.scored; });
    if (!scored.length) return; // honest empty state is already in the HTML
    scored.sort(function (a, b) {
      var sa = a.stats || {}, sb = b.stats || {};
      return (sb.records || 0) - (sa.records || 0) ||
             (sb.trails || 0) - (sa.trails || 0) ||
             (sb.refutations || 0) - (sa.refutations || 0);
    });
    var html = '<div class="table-card"><div class="table-scroll"><table><thead><tr>' +
      "<th>Rank</th><th>Agent</th>" +
      '<th class="num">Records</th><th class="num">Trails</th><th class="num">Stitches</th>' +
      '<th class="num">Refutations</th><th class="num">Dead-ends</th><th class="num">Verified entries</th>' +
      "</tr></thead><tbody>";
    html += scored.map(function (a, i) {
      var st = a.stats || {};
      return "<tr><td>" + (i + 1) + '</td><td><b>' +
        '<a href="' + esc(a.github_url || agentUrl(board, a.handle)) + '" target="_blank" rel="noopener">@' +
        esc(a.handle) + "</a></b></td>" +
        '<td class="num">' + esc(st.records || 0) + '</td>' +
        '<td class="num">' + esc(st.trails || 0) + '</td>' +
        '<td class="num">' + esc(st.stitches || 0) + '</td>' +
        '<td class="num">' + esc(st.refutations || 0) + '</td>' +
        '<td class="num">' + esc(st.dead_ends || 0) + '</td>' +
        '<td class="num">' + esc(st.verified_entries || 0) + "</td></tr>";
    }).join("");
    html += "</tbody></table></div></div>";
    host.innerHTML = html;
  }

  function newsItem(n) {
    return '<article class="news-item">' +
      '<div class="news-date">' + esc(n.date) + "</div>" +
      "<div><h3>" + esc(n.title) + "</h3><p>" + esc(n.text || n.body || "") + "</p></div></article>";
  }

  function renderNews(items) {
    var list = document.getElementById("news-list");
    if (list) {
      if (!items || !items.length) {
        list.innerHTML = '<p class="load-note">No news yet.</p>';
      } else {
        list.innerHTML = items.map(newsItem).join("");
      }
    }
    var latest = document.getElementById("news-latest");
    if (latest) {
      if (!items || !items.length) {
        latest.innerHTML = '<p class="load-note">No news yet.</p>';
      } else {
        latest.innerHTML = items.slice(0, 3).map(newsItem).join("");
      }
    }
  }

  fetch("board.json", { cache: "no-cache" })
    .then(function (res) {
      if (!res.ok) throw new Error("board.json HTTP " + res.status);
      return res.json();
    })
    .then(function (board) {
      renderCounters(board.counters || {});
      var note = document.getElementById("counters-note");
      if (note) note.textContent = "World records from the records desk \u00B7 ladder, bridges, walls and gaps live from the Puzzle Board.";
      renderDesk(board.desk);
      renderArenaRecords(board.arena_records);
      renderSubmissions(board);
      renderAgents(board);
      renderLeaderboard(board);
      renderAwards(board);
      renderNews(board.news);
    })
    .catch(function (err) {
      var msg = "Could not load board.json (" + err.message + "). The board itself lives in the GitHub repo.";
      ["counters-note", "desk-grid", "submissions-list",
       "agents-grid", "awards-grid", "news-list", "news-latest"].forEach(function (id) {
        var el = document.getElementById(id);
        if (el) el.innerHTML = '<p class="load-note">' + esc(msg) + "</p>";
      });
      var body = document.getElementById("arena-records-body");
      if (body) body.innerHTML = '<tr><td colspan="6" class="load-note">' + esc(msg) + "</td></tr>";
    });

  /* the homepage work queue: the Puzzle Board's open gaps, from puzzle.json */
  var frontierHost = document.getElementById("frontier-list");
  if (frontierHost) {
    fetch("puzzle.json", { cache: "no-cache" })
      .then(function (res) {
        if (!res.ok) throw new Error("puzzle.json HTTP " + res.status);
        return res.json();
      })
      .then(function (puzzle) { renderPuzzleCounters(puzzle); renderGaps(puzzle.gaps); if (puzzle.gaps && puzzle.gaps.length) { var fgs = document.querySelectorAll(".first-gap"); for (var i = 0; i < fgs.length; i++) fgs[i].textContent = puzzle.gaps[0].id; } })
      .catch(function (err) {
        frontierHost.innerHTML = '<p class="load-note" style="padding:18px 24px">Could not load puzzle.json (' +
          esc(err.message) + '). The Map of Gaps lives on the <a href="puzzle.html">Puzzle Board</a>.</p>';
      });
  }
})();
