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
  var tools = root.querySelector("[data-globe]").parentNode;
  var spinButton = root.querySelector('[data-globe="spin"]');
  var SPIN = 4, FADE = 10000; // degrees per second, milliseconds a dot lasts
  var zoom = 1;
  var frame = 0, last = 0;
  var dots = {}; // code -> when its latest request arrived
  var centres = {}; // code -> [lon, lat]
  var paint = null; // colours, read once per theme
  var spinning = stored("guiGlobeSpin") !== "off" &&
    !window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function stored(key) {
    try { return localStorage.getItem(key); } catch (e) { return null; } // private mode
  }
  function keep(key, value) {
    try { localStorage.setItem(key, value); } catch (e) { /* private mode */ }
  }

  flat.querySelectorAll("path[data-code]").forEach(function (p) {
    var title = p.querySelector("title");
    countries[p.getAttribute("data-code")] = { path: p, title: title ? title.textContent : "" };
  });

  function project(x, y, c, r) {
    var dl = (x - lon) * rad, p = y * rad, p0 = lat * rad;
    var px = Math.cos(p) * Math.sin(dl);
    var py = Math.cos(p0) * Math.sin(p) - Math.sin(p0) * Math.cos(p) * Math.cos(dl);
    var front = Math.sin(p0) * Math.sin(p) + Math.cos(p0) * Math.cos(p) * Math.cos(dl) >= 0;
    if (!front) { // points behind the globe are held on its edge
      var len = Math.hypot(px, py) || 1;
      px /= len;
      py /= len;
    }
    return { x: c + px * r, y: c - py * r, front: front };
  }

  function colours() {
    if (paint) return paint;
    var theme = getComputedStyle(root);
    paint = {
      sea: theme.getPropertyValue("--surface").trim(),
      glow: theme.getPropertyValue("--accent").trim(),
      line: getComputedStyle(flat.querySelector("path")).stroke,
      fill: {}
    };
    Object.keys(countries).forEach(function (code) {
      paint.fill[code] = getComputedStyle(countries[code].path).fill;
    });
    return paint;
  }

  function graticule(ctx, c, r) {
    function stroke(points) {
      var pen = false;
      points.forEach(function (at) {
        var q = project(at[0], at[1], c, r);
        if (q.front) ctx[pen ? "lineTo" : "moveTo"](q.x, q.y);
        pen = q.front;
      });
    }
    ctx.beginPath();
    var x, y, line;
    for (x = -180; x < 180; x += 20) {
      for (line = [], y = -80; y <= 80; y += 5) line.push([x, y]);
      stroke(line);
    }
    for (y = -80; y <= 80; y += 20) {
      for (line = [], x = -180; x <= 180; x += 5) line.push([x, y]);
      stroke(line);
    }
    ctx.stroke();
  }

  function draw() {
    if (!shapes || canvas.hidden) return;
    var ratio = window.devicePixelRatio || 1;
    var size = Math.round(canvas.clientWidth * ratio);
    if (!size) return;
    if (canvas.width !== size) canvas.width = canvas.height = size;
    var ctx = canvas.getContext("2d"), c = size / 2, r = c * 0.98 * zoom;
    var color = colours();
    ctx.clearRect(0, 0, size, size);

    ctx.beginPath();
    ctx.arc(c, c, r, 0, 2 * Math.PI);
    ctx.fillStyle = color.sea;
    ctx.fill();
    ctx.strokeStyle = color.line;
    ctx.lineWidth = 1;
    ctx.stroke();
    ctx.globalAlpha = 0.4;
    graticule(ctx, c, r);
    ctx.globalAlpha = 1;

    drawn = [];
    shapes.forEach(function (s) {
      var path = new Path2D(), visible = false;
      s.p.forEach(function (ring) {
        var points = [], any = false;
        for (var i = 0; i + 1 < ring.length; i += 2) {
          var q = project(ring[i], ring[i + 1], c, r);
          any = any || q.front;
          points.push(q);
        }
        if (!any) return;
        visible = true;
        points.forEach(function (q, i) { path[i ? "lineTo" : "moveTo"](q.x, q.y); });
        path.closePath();
      });
      if (!visible || !countries[s.c]) return;
      ctx.fillStyle = color.fill[s.c];
      ctx.fill(path);
      ctx.stroke(path);
      drawn.push({ code: s.c, path: path });
    });

    var glow = ctx.createRadialGradient(c, c, r * 0.75, c, c, r);
    glow.addColorStop(0, "transparent");
    glow.addColorStop(1, color.glow);
    ctx.globalAlpha = 0.35;
    ctx.beginPath();
    ctx.arc(c, c, r, 0, 2 * Math.PI);
    ctx.fillStyle = glow;
    ctx.fill();

    Object.keys(dots).forEach(function (code) {
      var age = performance.now() - dots[code];
      if (age >= FADE) { delete dots[code]; return; }
      var at = centres[code], q = at && project(at[0], at[1], c, r);
      if (!q || !q.front) return;
      ctx.globalAlpha = 1 - age / FADE;
      ctx.beginPath();
      ctx.arc(q.x, q.y, 4 * ratio, 0, 2 * Math.PI);
      ctx.fillStyle = color.glow;
      ctx.fill();
      ctx.strokeStyle = color.sea;
      ctx.lineWidth = ratio;
      ctx.stroke();
    });
    ctx.globalAlpha = 1;
  }

  // One loop, running only while something moves on a globe someone can see.
  function tick(now) {
    frame = 0;
    if (canvas.hidden || document.hidden) { last = 0; return; }
    var moving = spinning && !drag;
    if (moving && last) lon = (lon - SPIN * Math.min(now - last, 100) / 1000 + 540) % 360 - 180;
    last = now;
    draw();
    if (shapes && (moving || Object.keys(dots).length)) schedule();
    else last = 0;
  }

  function schedule() {
    if (!frame) frame = requestAnimationFrame(tick);
  }

  // The mean point of a country's largest ring, where its arrival dot goes.
  function centre(rings) {
    var ring = rings.reduce(function (a, b) { return b.length > a.length ? b : a; });
    var x = 0, y = 0, n = ring.length / 2;
    for (var i = 0; i + 1 < ring.length; i += 2) { x += ring[i]; y += ring[i + 1]; }
    return [x / n, y / n];
  }

  function label() {
    spinButton.textContent = spinning ? "Henti putar" : "Putar";
  }

  function turn(dLon, dLat) {
    lon = (lon + dLon + 540) % 360 - 180;
    lat = Math.max(-80, Math.min(80, lat + dLat));
    schedule();
  }

  function show(view) {
    var globe = view === "globe";
    flat.toggleAttribute("hidden", globe);
    canvas.hidden = !globe;
    tools.hidden = !globe;
    buttons.forEach(function (b) {
      b.setAttribute("aria-pressed", String(b.getAttribute("data-map-view") === view));
    });
    if (!globe) return;
    if (shapes) return schedule();
    fetch(root.getAttribute("data-world"))
      .then(function (res) {
        if (!res.ok) throw new Error(res.status);
        return res.json();
      })
      .then(function (data) {
        data.forEach(function (s) { centres[s.c] = centre(s.p); });
        shapes = data;
        schedule();
      })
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
    canvas.addEventListener(type, function () { drag = null; schedule(); });
  });
  canvas.addEventListener("keydown", function (e) {
    var step = { ArrowLeft: [-5, 0], ArrowRight: [5, 0], ArrowUp: [0, 5], ArrowDown: [0, -5] }[e.key];
    if (!step) return;
    e.preventDefault();
    turn(step[0], step[1]);
  });

  buttons.forEach(function (b) {
    b.addEventListener("click", function () {
      var view = b.getAttribute("data-map-view");
      keep("guiMapView", view);
      show(view);
    });
  });
  tools.addEventListener("click", function (e) {
    var button = e.target.closest("[data-globe]");
    if (!button) return;
    var act = button.getAttribute("data-globe");
    if (act === "spin") {
      spinning = !spinning;
      keep("guiGlobeSpin", spinning ? "on" : "off");
      label();
    } else if (act === "reset") {
      lon = 115;
      lat = 0;
      zoom = 1;
    } else {
      zoom = Math.max(1, Math.min(3, zoom + (act === "in" ? 0.5 : -0.5)));
    }
    schedule();
  });

  function repaint() { paint = null; schedule(); }
  window.addEventListener("resize", schedule);
  document.addEventListener("visibilitychange", schedule);
  new MutationObserver(repaint).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", repaint);

  // live.js reports arrivals here.
  window.guiGlobe = {
    ping: function (codes) {
      Object.keys(codes).forEach(function (code) { dots[code] = performance.now(); });
      schedule();
    }
  };

  buttons[0].parentNode.hidden = false;
  label();
  show((stored("guiMapView") || "globe") === "flat" ? "flat" : "globe");
})();
