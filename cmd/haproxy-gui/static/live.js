// The traffic page's live data: the since-opened counter for everyone, and for
// view_security the list of arriving requests. Every value from the log is set
// with textContent, never parsed as HTML.
(function () {
  "use strict";
  // Trafik has the counter; Ringkasan only lists the refused and flagged rows.
  var since = document.getElementById("live-since");
  var root = since || document.querySelector("#live-events[data-only]");
  if (!root) return;
  var fallback = document.getElementById("live-fallback");

  var panel = document.getElementById("live-panel"); // null without view_security
  var list = document.getElementById("live-list");
  var state = document.getElementById("live-state");
  var KEEP = 50, EVERY = 5000;
  var rows = [], marked = [], count = 0, missed = false;
  var position = null, attacks = !since;
  var busy = false, stopped = false, timer = 0;

  function el(tag, text, className) {
    var node = document.createElement(tag);
    if (text) node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  function row(r) {
    var item = el("li"), left = el("div");
    left.appendChild(el("strong", r.domain + r.path));
    var meta = el("span", "", "hint");
    var ip = el("a", r.ip);
    ip.href = "/security/ip/" + encodeURIComponent(r.ip);
    if (/^[A-Z]{2}$/.test(r.negara)) {
      var flag = el("img", "", "flag");
      flag.src = "/static/flags/" + r.negara.toLowerCase() + ".svg";
      flag.alt = "";
      meta.appendChild(flag);
    }
    meta.append((r.negara || "??") + " · ", ip, " · " + r.method + " " + r.status + " · " + r.waktu + (r.jaringan ? " · " + r.jaringan : ""));
    left.appendChild(meta);
    item.appendChild(left);
    if (r.tanda) {
      item.appendChild(el("span", r.tanda === "ditolak" ? "Ditolak" : "Dicatat",
        "badge " + (r.tanda === "ditolak" ? "badge-down" : "badge-maint")));
    }
    return item;
  }

  function render() {
    if (!list) return;
    var shown = attacks ? marked : rows;
    if (fallback) { // the last day's totals stay until a live row arrives
      if (!shown.length) return;
      fallback.hidden = true;
      list.hidden = false;
    }
    list.replaceChildren.apply(list, shown.map(row));
    if (!shown.length) {
      list.appendChild(el("li", attacks ? "Belum ada serangan." : "Belum ada permintaan.", "muted"));
    }
  }

  function take(reply) {
    position = reply.posisi;
    count += reply.baru;
    missed = missed || reply.terlewat;
    if (since) since.textContent = count.toLocaleString("id-ID") + (missed ? "+" : "");
    if (window.guiLivePaused) return; // app.js toggles it from the Jeda button
    if (window.guiGlobe) window.guiGlobe.ping(reply.negara);
    if (!reply.baris || !reply.baris.length) return;
    rows = reply.baris.concat(rows).slice(0, KEEP);
    marked = reply.serangan.concat(marked).slice(0, KEEP);
    render();
  }

  function poll() {
    clearTimeout(timer);
    if (busy || stopped || document.hidden) return;
    busy = true;
    var query = new URLSearchParams({ site: root.getAttribute("data-site") || "" });
    if (root.getAttribute("data-layer")) query.set("layer", root.getAttribute("data-layer"));
    if (position !== null) query.set("after", position);
    fetch("/api/traffic/live?" + query)
      .then(function (res) {
        var json = (res.headers.get("Content-Type") || "").indexOf("application/json") === 0;
        if (res.status === 503) throw new Error("Daftar langsung tidak tersedia");
        // An expired session answers with the login page instead of JSON.
        if (res.status === 401 || res.status === 403 || (res.ok && !json)) {
          stopped = true;
          throw new Error("Sesi berakhir. Muat ulang halaman.");
        }
        if (!res.ok) throw new Error("Terputus, mencoba lagi");
        return res.json();
      })
      .then(function (reply) {
        state.textContent = "";
        take(reply);
      })
      .catch(function (err) {
        // fetch and JSON failures carry the browser's English text.
        state.textContent = err instanceof TypeError || err instanceof SyntaxError ? "Terputus, mencoba lagi" : err.message;
      })
      .finally(function () {
        busy = false;
        if (!stopped) timer = setTimeout(poll, EVERY);
      });
  }

  if (panel) {
    panel.hidden = false;
    panel.addEventListener("click", function (e) {
      var button = e.target.closest("[data-live-filter]");
      if (!button) return;
      attacks = button.getAttribute("data-live-filter") === "attack";
      panel.querySelectorAll("[data-live-filter]").forEach(function (b) {
        b.setAttribute("aria-pressed", String(b === button));
      });
      render();
    });
    render();
  }
  document.addEventListener("visibilitychange", poll);
  poll();
})();
