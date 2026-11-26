(function () {
  "use strict";

  function onReady(callback) {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", callback, { once: true });
    } else {
      callback();
    }
  }

  function readJsonScript(id) {
    var node = document.getElementById(id);
    if (!node) {
      return null;
    }
    try {
      return JSON.parse(node.textContent || "{}");
    } catch (error) {
      return null;
    }
  }

  function number(value, fallback) {
    var parsed = parseInt(value, 10);
    return isNaN(parsed) ? fallback : parsed;
  }

  function formatBytes(bytes) {
    var value = Math.max(0, number(bytes, 0));
    if (value < 1024) {
      return value + " B";
    }
    if (value < 1024 * 1024) {
      return (value / 1024).toFixed(1) + " KB";
    }
    return (value / (1024 * 1024)).toFixed(1) + " MB";
  }

  function chartTheme() {
    if (typeof Chart === "undefined") {
      return;
    }
    Chart.defaults.color = "#9aa8c2";
    Chart.defaults.font.family = "Inter, Segoe UI, system-ui, sans-serif";
    Chart.defaults.font.size = 11;
  }

  function tooltipStyle() {
    return {
      backgroundColor: "rgba(8, 15, 28, 0.95)",
      borderColor: "rgba(226, 195, 122, 0.4)",
      borderWidth: 1,
      padding: 12,
      displayColors: false
    };
  }

  function initCharts() {
    if (typeof Chart === "undefined") {
      return;
    }
    chartTheme();
    var payload = readJsonScript("bs-dashboard-data") || {};
    var levels = payload.riskLevels || {};
    var severities = payload.severities || {};
    var activity = payload.activity || [];

    var riskCanvas = document.getElementById("risk-chart");
    if (riskCanvas && riskCanvas.getContext) {
      var levelKeys = ["critical", "high", "medium", "low"];
      var levelValues = levelKeys.map(function (key) {
        return number(levels[key], number(riskCanvas.getAttribute("data-" + key), 0));
      });
      new Chart(riskCanvas.getContext("2d"), {
        type: "doughnut",
        data: {
          labels: ["Critical", "High", "Medium", "Low"],
          datasets: [{
            data: levelValues,
            backgroundColor: ["#ff6b7a", "#ff9d5c", "#e6cf72", "#79c7a3"],
            borderColor: "rgba(5, 9, 18, 0.85)",
            borderWidth: 3,
            hoverOffset: 8
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: "68%",
          animation: { duration: 900 },
          plugins: { legend: { display: false }, tooltip: tooltipStyle() }
        }
      });
    }

    var severityCanvas = document.getElementById("severity-chart");
    if (severityCanvas && severityCanvas.getContext) {
      var severityKeys = ["critical", "high", "medium", "low", "info"];
      var severityValues = severityKeys.map(function (key) {
        return number(severities[key], 0);
      });
      new Chart(severityCanvas.getContext("2d"), {
        type: "bar",
        data: {
          labels: ["Critical", "High", "Medium", "Low", "Info"],
          datasets: [{
            data: severityValues,
            backgroundColor: ["#ff6b7a", "#ff9d5c", "#e6cf72", "#79c7a3", "#8fb7eb"],
            borderRadius: 8,
            borderSkipped: false
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: { duration: 900 },
          plugins: { legend: { display: false }, tooltip: tooltipStyle() },
          scales: {
            x: {
              grid: { display: false },
              ticks: { color: "#9aa8c2" }
            },
            y: {
              beginAtZero: true,
              ticks: { precision: 0, color: "#9aa8c2" },
              grid: { color: "rgba(196, 211, 240, 0.08)" }
            }
          }
        }
      });
    }

    var activityCanvas = document.getElementById("activity-chart");
    if (activityCanvas && activityCanvas.getContext) {
      new Chart(activityCanvas.getContext("2d"), {
        type: "line",
        data: {
          labels: activity.map(function (item) { return item.label; }),
          datasets: [{
            data: activity.map(function (item) { return number(item.count, 0); }),
            borderColor: "#e2c37a",
            backgroundColor: "rgba(226, 195, 122, 0.12)",
            pointBackgroundColor: "#e2c37a",
            pointBorderColor: "rgba(5, 9, 18, 0.9)",
            pointRadius: 3,
            tension: 0.35,
            fill: true
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: { duration: 900 },
          plugins: { legend: { display: false }, tooltip: tooltipStyle() },
          scales: {
            x: {
              grid: { display: false },
              ticks: { color: "#9aa8c2", maxRotation: 0, autoSkip: true }
            },
            y: {
              beginAtZero: true,
              ticks: { precision: 0, color: "#9aa8c2" },
              grid: { color: "rgba(196, 211, 240, 0.08)" }
            }
          }
        }
      });
    }
  }

  function initScene() {
    var host = document.getElementById("security-scene");
    if (!host || typeof THREE === "undefined") {
      return;
    }

    var width = host.clientWidth;
    var height = host.clientHeight;
    if (!width || !height) {
      return;
    }

    var scene = new THREE.Scene();
    var camera = new THREE.PerspectiveCamera(46, width / height, 0.1, 100);
    camera.position.set(0, 1.1, 8);

    var renderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    } catch (error) {
      return;
    }
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(width, height);
    host.appendChild(renderer.domElement);

    var group = new THREE.Group();
    scene.add(group);

    var frame = new THREE.LineSegments(
      new THREE.EdgesGeometry(new THREE.BoxGeometry(3.4, 2.3, 0.24)),
      new THREE.LineBasicMaterial({ color: 0xe2c37a, transparent: true, opacity: 0.85 })
    );
    group.add(frame);

    var outline = new THREE.Shape();
    outline.moveTo(0, 1.2);
    outline.lineTo(1, 0.72);
    outline.lineTo(0.9, -0.32);
    outline.lineTo(0, -1.2);
    outline.lineTo(-0.9, -0.32);
    outline.lineTo(-1, 0.72);
    outline.lineTo(0, 1.2);

    var shield = new THREE.Line(
      new THREE.BufferGeometry().setFromPoints(outline.getPoints(16)),
      new THREE.LineBasicMaterial({ color: 0xc9d4e8, transparent: true, opacity: 0.95 })
    );
    shield.position.z = 0.3;
    group.add(shield);

    var core = new THREE.Mesh(
      new THREE.IcosahedronGeometry(0.42, 1),
      new THREE.MeshBasicMaterial({ color: 0xe2c37a, wireframe: true, transparent: true, opacity: 0.7 })
    );
    core.position.z = 0.3;
    group.add(core);

    var rings = [];
    for (var i = 0; i < 3; i += 1) {
      var ring = new THREE.Mesh(
        new THREE.TorusGeometry(1.9 + i * 0.5, 0.012, 8, 120),
        new THREE.MeshBasicMaterial({
          color: i === 1 ? 0xe2c37a : 0x6b92cf,
          wireframe: true,
          transparent: true,
          opacity: 0.55 - i * 0.12
        })
      );
      ring.rotation.x = Math.PI / 2.4 + i * 0.22;
      rings.push(ring);
      group.add(ring);
    }

    var total = 240;
    var positions = new Float32Array(total * 3);
    for (var p = 0; p < total; p += 1) {
      positions[p * 3] = (Math.random() - 0.5) * 13;
      positions[p * 3 + 1] = (Math.random() - 0.5) * 9;
      positions[p * 3 + 2] = (Math.random() - 0.5) * 8 - 2;
    }
    var particleGeometry = new THREE.BufferGeometry();
    particleGeometry.setAttribute("position", new THREE.BufferAttribute(positions, 3));
    var particles = new THREE.Points(
      particleGeometry,
      new THREE.PointsMaterial({ color: 0xc9d4e8, size: 0.035, transparent: true, opacity: 0.72 })
    );
    scene.add(particles);

    var clock = new THREE.Clock();

    function animate() {
      window.requestAnimationFrame(animate);
      var time = clock.getElapsedTime();
      group.rotation.y = Math.sin(time * 0.25) * 0.36;
      group.rotation.x = Math.sin(time * 0.17) * 0.12;
      shield.rotation.z = Math.sin(time * 0.42) * 0.05;
      core.rotation.y = time * 0.45;
      core.rotation.x = time * 0.2;
      rings.forEach(function (item, index) {
        item.rotation.z += 0.002 + index * 0.0012;
      });
      particles.rotation.y = time * 0.018;
      renderer.render(scene, camera);
    }
    animate();

    window.addEventListener("resize", function () {
      var nextWidth = host.clientWidth;
      var nextHeight = host.clientHeight;
      if (!nextWidth || !nextHeight) {
        return;
      }
      camera.aspect = nextWidth / nextHeight;
      camera.updateProjectionMatrix();
      renderer.setSize(nextWidth, nextHeight);
    });
  }

  function initGsap() {
    if (typeof gsap === "undefined") {
      return;
    }
    var targets = document.querySelectorAll(".fade-in");
    if (!targets.length) {
      return;
    }
    gsap.from(targets, {
      opacity: 0,
      y: 26,
      duration: 0.85,
      stagger: 0.09,
      ease: "power2.out",
      clearProps: "opacity,transform"
    });
  }

  function shortLabel(value) {
    var text = String(value || "permission");
    return text.length > 20 ? text.slice(0, 19) + "…" : text;
  }

  function initNetwork() {
    var canvas = document.getElementById("permission-network");
    if (!canvas || !canvas.getContext) {
      return;
    }
    var context = canvas.getContext("2d");
    if (!context) {
      return;
    }

    var payload = readJsonScript("bs-dashboard-data") || {};
    var permissions = payload.permissionNetwork || [];
    var width = canvas.clientWidth || 760;
    var height = canvas.clientHeight || 330;

    function resize() {
      var ratio = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * ratio);
      canvas.height = Math.round(height * ratio);
      context.setTransform(ratio, 0, 0, ratio, 0, 0);
    }
    resize();

    var genericNodes = [];
    for (var i = 0; i < 26; i += 1) {
      genericNodes.push({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.34,
        vy: (Math.random() - 0.5) * 0.34,
        radius: 1.8 + Math.random() * 2.6,
        accent: i % 5 === 0
      });
    }

    function drawPermissionNetwork(time) {
      var centerX = width / 2;
      var centerY = height / 2;
      var ringRadius = Math.min(width, height) * 0.36;
      var nodes = permissions.map(function (item, index) {
        var angle = (index / permissions.length) * Math.PI * 2 - Math.PI / 2 + Math.sin(time * 0.00035 + index) * 0.035;
        var radius = ringRadius + Math.sin(time * 0.0007 + index * 1.7) * 8;
        return {
          label: item.permission,
          count: number(item.count, 0),
          x: centerX + Math.cos(angle) * radius,
          y: centerY + Math.sin(angle) * radius,
          radius: 4 + Math.min(8, number(item.count, 0) * 1.2),
          accent: index % 3 === 0
        };
      });

      context.beginPath();
      context.strokeStyle = "rgba(226, 195, 122, 0.18)";
      context.lineWidth = 1;
      context.arc(centerX, centerY, ringRadius, 0, Math.PI * 2);
      context.stroke();

      nodes.forEach(function (node, index) {
        context.beginPath();
        context.strokeStyle = "rgba(226, 195, 122, 0.35)";
        context.moveTo(centerX, centerY);
        context.lineTo(node.x, node.y);
        context.stroke();

        var next = nodes[(index + 1) % nodes.length];
        if (next) {
          context.beginPath();
          context.strokeStyle = "rgba(143, 183, 235, 0.16)";
          context.moveTo(node.x, node.y);
          context.lineTo(next.x, next.y);
          context.stroke();
        }
      });

      context.beginPath();
      context.fillStyle = "#e2c37a";
      context.arc(centerX, centerY, 7, 0, Math.PI * 2);
      context.fill();
      context.font = "600 11px Inter, Segoe UI, sans-serif";
      context.textAlign = "center";
      context.fillStyle = "rgba(238, 242, 251, 0.9)";
      context.fillText("Extension", centerX, centerY - 16);

      nodes.forEach(function (node) {
        context.beginPath();
        context.fillStyle = node.accent ? "#e2c37a" : "rgba(180, 200, 235, 0.88)";
        context.arc(node.x, node.y, node.radius, 0, Math.PI * 2);
        context.fill();
        context.textAlign = node.x > width * 0.7 ? "right" : "left";
        context.fillStyle = "rgba(154, 168, 194, 0.82)";
        context.fillText(shortLabel(node.label), node.x + (node.x > width * 0.7 ? -10 : 10), node.y + 4);
      });
    }

    function drawGenericNetwork() {
      genericNodes.forEach(function (node) {
        node.x += node.vx;
        node.y += node.vy;
        if (node.x < 0 || node.x > width) {
          node.vx *= -1;
        }
        if (node.y < 0 || node.y > height) {
          node.vy *= -1;
        }
      });

      for (var a = 0; a < genericNodes.length; a += 1) {
        for (var b = a + 1; b < genericNodes.length; b += 1) {
          var dx = genericNodes[a].x - genericNodes[b].x;
          var dy = genericNodes[a].y - genericNodes[b].y;
          var distance = Math.sqrt(dx * dx + dy * dy);
          if (distance < 135) {
            context.beginPath();
            context.strokeStyle = "rgba(226, 195, 122, " + (0.24 * (1 - distance / 135)).toFixed(3) + ")";
            context.lineWidth = 1;
            context.moveTo(genericNodes[a].x, genericNodes[a].y);
            context.lineTo(genericNodes[b].x, genericNodes[b].y);
            context.stroke();
          }
        }
      }

      genericNodes.forEach(function (item) {
        context.beginPath();
        context.fillStyle = item.accent ? "#e2c37a" : "rgba(180, 200, 235, 0.78)";
        context.arc(item.x, item.y, item.radius, 0, Math.PI * 2);
        context.fill();
      });
    }

    function draw(time) {
      window.requestAnimationFrame(draw);
      context.clearRect(0, 0, width, height);
      if (permissions.length) {
        drawPermissionNetwork(time);
      } else {
        drawGenericNetwork();
      }
    }
    window.requestAnimationFrame(draw);

    window.addEventListener("resize", function () {
      width = canvas.clientWidth || width;
      height = canvas.clientHeight || height;
      resize();
    });
  }

  function initDropzone() {
    var zone = document.querySelector("[data-dropzone]");
    if (!zone) {
      return;
    }
    var input = zone.querySelector("[data-file-input]");
    var name = zone.querySelector("[data-file-name]");
    var size = zone.querySelector("[data-file-size]");
    if (!input || !name || !size) {
      return;
    }

    function update() {
      var file = input.files && input.files[0];
      if (!file) {
        name.textContent = "Drop a ZIP archive here";
        size.textContent = "or click to browse · .zip only";
        zone.classList.remove("has-file");
        return;
      }
      name.textContent = file.name;
      size.textContent = formatBytes(file.size) + " · ready to upload";
      zone.classList.add("has-file");
    }

    input.addEventListener("change", update);
    ["dragenter", "dragover"].forEach(function (eventName) {
      zone.addEventListener(eventName, function (event) {
        event.preventDefault();
        event.stopPropagation();
        zone.classList.add("dragging");
      });
    });
    ["dragleave", "drop"].forEach(function (eventName) {
      zone.addEventListener(eventName, function (event) {
        event.preventDefault();
        event.stopPropagation();
        zone.classList.remove("dragging");
      });
    });
    zone.addEventListener("drop", function (event) {
      if (!event.dataTransfer || !event.dataTransfer.files || !event.dataTransfer.files.length) {
        return;
      }
      input.files = event.dataTransfer.files;
      update();
    });
    update();
  }

  function initTableFilters() {
    var inputs = document.querySelectorAll("[data-filter-input]");
    Array.prototype.forEach.call(inputs, function (input) {
      var id = input.getAttribute("data-filter-input");
      var table = document.getElementById(id) || document.querySelector('[data-filter-table="' + id + '"]');
      if (!table) {
        return;
      }
      var body = table.querySelector("tbody");
      var rows = body ? body.querySelectorAll("tr[data-filter-row]") : [];
      if (!body || !rows.length) {
        return;
      }
      var headerCount = table.querySelectorAll("thead th").length || 1;
      var notice = document.createElement("tr");
      var cell = document.createElement("td");
      cell.colSpan = headerCount;
      cell.className = "table-empty";
      cell.textContent = "No visible rows match this filter.";
      notice.appendChild(cell);
      notice.hidden = true;
      body.appendChild(notice);

      input.addEventListener("input", function () {
        var term = input.value.trim().toLowerCase();
        var visible = 0;
        Array.prototype.forEach.call(rows, function (row) {
          var matches = !term || row.textContent.toLowerCase().indexOf(term) !== -1;
          row.hidden = !matches;
          if (matches) {
            visible += 1;
          }
        });
        notice.hidden = visible !== 0;
      });
    });
  }

  function initNavigation() {
    var sidebar = document.getElementById("app-sidebar");
    var toggle = document.querySelector("[data-sidebar-toggle]");
    var overlay = document.querySelector("[data-sidebar-close]");

    function close() {
      if (sidebar) {
        sidebar.classList.remove("is-open");
      }
      if (overlay) {
        overlay.classList.remove("is-visible");
      }
      if (toggle) {
        toggle.setAttribute("aria-expanded", "false");
      }
    }

    if (sidebar && toggle && overlay) {
      toggle.addEventListener("click", function () {
        var open = !sidebar.classList.contains("is-open");
        sidebar.classList.toggle("is-open", open);
        overlay.classList.toggle("is-visible", open);
        toggle.setAttribute("aria-expanded", open ? "true" : "false");
      });
      overlay.addEventListener("click", close);
      document.addEventListener("keydown", function (event) {
        if (event.key === "Escape") {
          close();
        }
      });
      Array.prototype.forEach.call(sidebar.querySelectorAll("a"), function (link) {
        link.addEventListener("click", close);
      });
    }

    var path = window.location.pathname.replace(/\/$/, "") || "/";
    var links = document.querySelectorAll(".side-nav .side-link");
    var best = null;
    Array.prototype.forEach.call(links, function (link) {
      var href = (link.getAttribute("href") || "").replace(/\/$/, "") || "/";
      if (path === href || (href !== "/" && path.indexOf(href + "/") === 0)) {
        if (!best || href.length > best.href.length) {
          best = { link: link, href: href };
        }
      }
    });
    if (best) {
      Array.prototype.forEach.call(links, function (link) {
        link.classList.remove("active");
        link.removeAttribute("aria-current");
      });
      best.link.classList.add("active");
      best.link.setAttribute("aria-current", "page");
    }
  }

  function readCookie(name) {
    var parts = document.cookie ? document.cookie.split(";") : [];
    for (var i = 0; i < parts.length; i += 1) {
      var item = parts[i].trim();
      if (item.indexOf(name + "=") === 0) {
        return decodeURIComponent(item.slice(name.length + 1));
      }
    }
    return "";
  }

  function initStatusPolling() {
    var page = document.querySelector("[data-scan-page]");
    if (!page) {
      return;
    }
    var status = page.getAttribute("data-scan-status") || "";
    if (status !== "queued" && status !== "analyzing") {
      return;
    }
    var packageId = page.getAttribute("data-package-id");
    var pill = document.querySelector("[data-scan-pill]");
    var label = document.querySelector("[data-scan-progress-label]");
    var attempts = 0;

    function apply(payload) {
      if (!payload || !payload.status) {
        return;
      }
      if (pill) {
        pill.textContent = payload.status.charAt(0).toUpperCase() + payload.status.slice(1);
      }
      if (label && payload.latest_scan) {
        label.textContent =
          (payload.latest_scan.stage || "queued").charAt(0).toUpperCase() +
          (payload.latest_scan.stage || "queued").slice(1) +
          " · " +
          number(payload.latest_scan.progress, 0) +
          "%";
      }
      if (payload.status !== "queued" && payload.status !== "analyzing") {
        window.clearInterval(timer);
        window.location.reload();
      }
    }

    var timer = window.setInterval(function () {
      if (!packageId || attempts >= 40) {
        window.clearInterval(timer);
        return;
      }
      attempts += 1;
      window
        .fetch("/api/v1/packages/" + packageId + "/status/", {
          credentials: "same-origin",
          headers: { Accept: "application/json" }
        })
        .then(function (response) {
          if (!response.ok) {
            return null;
          }
          return response.json();
        })
        .then(apply)
        .catch(function () {
          window.clearInterval(timer);
        });
    }, 3000);
  }

  function initSuppressions() {
    document.addEventListener("click", function (event) {
      var target = event.target;
      if (!target || !target.closest) {
        return;
      }
      var button = target.closest("[data-suppress-finding]");
      if (!button) {
        return;
      }
      var kind = button.getAttribute("data-kind");
      var objectId = button.getAttribute("data-finding-id");
      if (!kind || !objectId) {
        return;
      }
      button.disabled = true;
      window
        .fetch("/api/v1/suppressions/", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/json",
            "X-CSRFToken": readCookie("csrftoken")
          },
          body: JSON.stringify({
            kind: kind,
            object_id: objectId,
            reason: "Suppressed from dashboard"
          })
        })
        .then(function (response) {
          if (response.ok || response.status === 200 || response.status === 201) {
            window.location.reload();
            return;
          }
          button.disabled = false;
        })
        .catch(function () {
          button.disabled = false;
        });
    });
  }

  onReady(function () {
    initNavigation();
    initScene();
    initGsap();
    initCharts();
    initNetwork();
    initDropzone();
    initTableFilters();
    initStatusPolling();
    initSuppressions();
  });
})();
