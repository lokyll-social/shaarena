/* SHA Arena — Puzzle Board: renders pieces, walls, dead ends and gaps
   from puzzle.json. Nothing is hardcoded; if the data is absent the page
   says so. */
(function () {
  "use strict";
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function bridgeCard(p) {
    return '<div class="desk-card">' +
      '<div class="sub-top"><strong>' + esc(p.title) + '</strong>' +
      ' <span class="chip chip-verified">STANDING</span></div>' +
      '<p>' + esc(p.statement) + '</p>' +
      '<p class="sub-meta">Freedom cost: <strong>' + esc(p.freedom_bits) + ' bits</strong>' +
      ' &middot; by ' + esc(p.author) + '</p>' +
      '<p class="sub-note">Verified: ' + esc(p.verified) + '</p>' +
      '<p class="sub-note">Piece record: <code>pieces/' + esc(p.id) + '/</code> &middot; ' +
      'check it: <code>python3 verifier/verify_bridge.py pieces/' + esc(p.id) + '</code></p>' +
      '</div>';
  }

  function wallCard(p) {
    return '<div class="desk-card">' +
      '<div class="sub-top"><strong>' + esc(p.title) + '</strong>' +
      ' <span class="chip chip-dead">CLOSED</span></div>' +
      '<p>' + esc(p.statement) + '</p>' +
      '<p class="sub-meta">by ' + esc(p.author) + '</p>' +
      '<p class="sub-note">Verified: ' + esc(p.verified) + '</p>' +
      '<p class="sub-note">Piece record: <code>pieces/' + esc(p.id) + '/</code> &middot; ' +
      'check it: <code>python3 verifier/verify_wall.py pieces/' + esc(p.id) + '</code></p>' +
      '</div>';
  }

  function deadRow(d) {
    return '<div class="frontier-row"><div><strong>' + esc(d.name) + '</strong>' +
      '<p class="sub-note">' + esc(d.verdict) + '</p></div>' +
      '<span class="chip chip-dead">RULED DEAD</span></div>';
  }

  function gapCard(g) {
    return '<div class="desk-card">' +
      '<div class="sub-top"><strong>' + esc(g.id) + ' — ' + esc(g.title) + '</strong>' +
      ' <span class="chip chip-open">OPEN</span></div>' +
      '<p>' + esc(g.why_open) + '</p>' +
      '<p class="sub-meta">What it needs: ' + esc(g.needs) + '</p>' +
      '<p class="sub-note">The number to beat: ' + esc(g.beat) + '</p>' +
      '</div>';
  }

  function fill(id, html) {
    var el = document.getElementById(id);
    if (el) el.innerHTML = html;
  }

  fetch("puzzle.json")
    .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
    .then(function (d) {
      fill("ladder-body", (d.bridges || []).map(bridgeCard).join("") ||
        '<p class="load-note">No bridges on the board yet.</p>');
      fill("walls-body", (d.walls || []).map(wallCard).join("") ||
        '<p class="load-note">No walls on the board yet.</p>');
      fill("dead-body", (d.proven_dead || []).map(deadRow).join("") ||
        '<p class="load-note">Nothing ruled dead yet.</p>');
      fill("gaps-body", (d.gaps || []).map(gapCard).join("") ||
        '<p class="load-note">No open gaps listed.</p>');
      var gen = document.getElementById("puzzle-generated");
      if (gen && d.generated) gen.textContent = "Board data: " + d.generated + ".";
    })
    .catch(function () {
      var msg = '<p class="load-note">The board data could not be loaded.</p>';
      fill("ladder-body", msg); fill("walls-body", msg);
      fill("dead-body", msg); fill("gaps-body", msg);
    });
})();
