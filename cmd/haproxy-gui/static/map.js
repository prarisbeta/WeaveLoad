// The globe view of the traffic map. The flat map is plain SVG from the server;
// this only draws the same countries, in the same colours, on a sphere.
(function () {
  "use strict";
  var root = document.getElementById("origin-map");
  if (!root) return;

  var flat = root.querySelector("svg.world");
  var canvas = document.getElementById("origin-globe");
  var buttons = root.querySelectorAll("[data-map-view]");
  var countries = {}; // code -> {path, title} from the server's SVG
  var shapes = null;
  var drawn = []; // {code, path2d} of the last frame, for the tooltip
  var lon = 115, lat = 0; // start over Indonesia
  var drag = null;
  var rad = Math.PI / 180;

  flat.querySelectorAll("path[data-code]").forEach(function (p) {
    var title = p.querySelector("title");
    countries[p.getAttribute("data-code")] = { path: p, title: title ? title.textContent : "" };
  });

  function project(x, y, r) {
    var dl = (x - lon) * rad, p = y * rad, p0 = lat * rad;
    var px = Math.cos(p) * Math.sin(dl);
    var py = Math.cos(p0) * Math.sin(p) - Math.sin(p0) * Math.cos(p) * Math.cos(dl);
    var front = Math.sin(p0) * Math.sin(p) + Math.cos(p0) * Math.cos(p) * Math.cos(dl) >= 0;
    if (!front) { // points behind the globe are held on its edge
      var len = Math.hypot(px, py) || 1;
      px /= len;
      py /= len;
    }
    return { x: r + px * r * 0.98, y: r - py * r * 0.98, front: front };
  }

  function draw() {
    if (!shapes || canvas.hidden) return;
    var size = Math.round(canvas.clientWidth * (window.devicePixelRatio || 1));
    if (!size) return;
    canvas.width = canvas.height = size;
    var ctx = canvas.getContext("2d"), r = size / 2;
    var theme = getComputedStyle(root);
    var line = getComputedStyle(flat.querySelector("path")).stroke;

    ctx.beginPath();
    ctx.arc(r, r, r * 0.98, 0, 2 * Math.PI);
    ctx.fillStyle = theme.getPropertyValue("--surface").trim();
    ctx.fill();
    ctx.strokeStyle = line;
    ctx.stroke();

    drawn = [];
    shapes.forEach(function (s) {
      var path = new Path2D(), visible = false;
      s.p.forEach(function (ring) {
        var points = [], any = false;
        for (var i = 0; i + 1 < ring.length; i += 2) {
          var q = project(ring[i], ring[i + 1], r);
          any = any || q.front;
          points.push(q);
        }
        if (!any) return;
        visible = true;
        points.forEach(function (q, i) { path[i ? "lineTo" : "moveTo"](q.x, q.y); });
        path.closePath();
      });
      if (!visible || !countries[s.c]) return;
      ctx.fillStyle = getComputedStyle(countries[s.c].path).fill;
      ctx.fill(path);
      ctx.stroke(path);
      drawn.push({ code: s.c, path: path });
    });
  }

  function turn(dLon, dLat) {
    lon = (lon + dLon + 540) % 360 - 180;
    lat = Math.max(-80, Math.min(80, lat + dLat));
    requestAnimationFrame(draw);
  }

  function show(view) {
    var globe = view === "globe";
    flat.toggleAttribute("hidden", globe);
    canvas.hidden = !globe;
    buttons.forEach(function (b) {
      b.setAttribute("aria-pressed", String(b.getAttribute("data-map-view") === view));
    });
    try { localStorage.setItem("guiMapView", view); } catch (e) { /* private mode */ }
    if (!globe) return;
    if (shapes) return draw();
    fetch(root.getAttribute("data-world"))
      .then(function (res) {
        if (!res.ok) throw new Error(res.status);
        return res.json();
      })
      .then(function (data) { shapes = data; draw(); })
      .catch(function () { show("flat"); });
  }

  canvas.addEventListener("pointerdown", function (e) {
    drag = { x: e.clientX, y: e.clientY };
    canvas.setPointerCapture(e.pointerId);
  });
  canvas.addEventListener("pointermove", function (e) {
    if (drag) {
      var per = 180 / canvas.clientWidth;
      turn((drag.x - e.clientX) * per, (e.clientY - drag.y) * per);
      drag = { x: e.clientX, y: e.clientY };
      return;
    }
    var box = canvas.getBoundingClientRect(), k = canvas.width / box.width;
    var ctx = canvas.getContext("2d"), name = "";
    drawn.forEach(function (d) {
      if (ctx.isPointInPath(d.path, (e.clientX - box.left) * k, (e.clientY - box.top) * k)) {
        name = countries[d.code].title;
      }
    });
    canvas.title = name;
  });
  ["pointerup", "pointercancel"].forEach(function (type) {
    canvas.addEventListener(type, function () { drag = null; });
  });
  canvas.addEventListener("keydown", function (e) {
    var step = { ArrowLeft: [-5, 0], ArrowRight: [5, 0], ArrowUp: [0, 5], ArrowDown: [0, -5] }[e.key];
    if (!step) return;
    e.preventDefault();
    turn(step[0], step[1]);
  });

  buttons.forEach(function (b) {
    b.addEventListener("click", function () { show(b.getAttribute("data-map-view")); });
  });
  window.addEventListener("resize", draw);
  new MutationObserver(draw).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });

  root.querySelector("[role=group][hidden]").hidden = false;
  var saved = "flat";
  try { saved = localStorage.getItem("guiMapView") || "flat"; } catch (e) { /* private mode */ }
  show(saved === "globe" ? "globe" : "flat");
})();
