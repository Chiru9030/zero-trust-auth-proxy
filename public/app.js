(() => {
  let jwt = sessionStorage.getItem("zt_jwt") || "";
  let currentActor = sessionStorage.getItem("zt_actor") || "guest";

  const sessionPill = document.getElementById("sessionPill");

  function showToast(msg, isError) {
    const t = document.getElementById("toast");
    t.textContent = msg;
    t.className = isError ? "toast error" : "toast";
    setTimeout(() => { t.className = "toast hidden"; }, 3500);
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function addRow(parent, title, right, isAllow, sub) {
    const row = document.createElement("div");
    row.className = "row-item";
    const top = document.createElement("div");
    top.className = "row-top";
    const l = document.createElement("span");
    l.textContent = title;
    const r = document.createElement("span");
    r.textContent = right;
    r.className = isAllow ? "dec-allow" : "dec-deny";
    top.appendChild(l);
    top.appendChild(r);
    row.appendChild(top);
    if (sub) {
      const s = document.createElement("div");
      s.className = "row-sub";
      s.textContent = sub;
      row.appendChild(s);
    }
    parent.appendChild(row);
  }

  function updateSessionUI() {
    document.getElementById("kpiActor").textContent = currentActor;
    if (jwt) {
      sessionPill.textContent = "VERIFIED (" + currentActor + ")";
      sessionPill.className = "pill pill-ready";
    } else {
      sessionPill.textContent = "UNAUTHENTICATED";
      sessionPill.className = "pill pill-locked";
    }
  }

  async function apiCall(path, options = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, options.headers || {});
    if (jwt) headers.Authorization = "Bearer " + jwt;
    const resp = await fetch(path, Object.assign({}, options, { headers }));
    const data = await resp.json().catch(() => ({}));
    return { ok: resp.ok, status: resp.status, data };
  }

  async function refreshDashboard() {
    if (!jwt) return;
    const [pRes, aRes] = await Promise.all([apiCall("/api/policies"), apiCall("/api/audit-logs")]);
    if (!pRes.ok || !aRes.ok) return;

    const policies = pRes.data.policies || [];
    const logs = aRes.data.logs || [];

    document.getElementById("kpiPolicies").textContent = String(policies.length);
    const allows = logs.filter((l) => l.decision === "ALLOW_VERIFIED" || l.decision === "ISSUED_JWT").length;
    const denies = logs.filter((l) => l.decision.startsWith("DENY_")).length;
    document.getElementById("kpiAllows").textContent = String(allows);
    document.getElementById("kpiDenies").textContent = String(denies);

    const polBox = document.getElementById("policyList");
    clearEl(polBox);
    policies.forEach((p) => {
      addRow(
        polBox,
        p.name + " (" + p.path_prefix + ")",
        p.require_device_trust ? "DEVICE TRUST REQUIRED" : "STANDARD RBAC",
        true,
        "Allowed roles: " + p.allowed_roles
      );
    });

    const miniBox = document.getElementById("miniAuditList");
    const fullBox = document.getElementById("fullAuditList");
    clearEl(miniBox);
    clearEl(fullBox);
    logs.slice(0, 6).forEach((l) => {
      const ok = !l.decision.startsWith("DENY_");
      addRow(miniBox, l.method + " " + l.path, l.decision, ok, `${l.actor} (${l.role}) • Device: ${l.device_posture}`);
    });
    logs.forEach((l) => {
      const ok = !l.decision.startsWith("DENY_");
      addRow(fullBox, l.method + " " + l.path, l.decision, ok, `${l.actor} (${l.role}) • ${l.reason} • ${l.created_at}`);
    });
  }

  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(tab.dataset.tab).classList.add("active");
    });
  });

  document.getElementById("loginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const username = document.getElementById("loginUser").value.trim();
    const passcode = document.getElementById("loginPass").value;
    const res = await apiCall("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, passcode }),
    });
    if (!res.ok) {
      showToast(res.data.error || "Sign in failed", true);
      return;
    }
    jwt = res.data.token;
    currentActor = `${res.data.username}:${res.data.role}`;
    sessionStorage.setItem("zt_jwt", jwt);
    sessionStorage.setItem("zt_actor", currentActor);
    document.getElementById("loginPass").value = "";
    updateSessionUI();
    showToast("Verified Zero-Trust JWT issued", false);
    await refreshDashboard();
  });

  document.getElementById("evalForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const method = document.getElementById("evalMethod").value;
    const reqPath = document.getElementById("evalPath").value;
    const devicePosture = document.getElementById("evalPosture").value;
    const res = await apiCall("/api/proxy/evaluate", {
      method: "POST",
      body: JSON.stringify({ method, path: reqPath, devicePosture }),
    });
    const badge = document.getElementById("verdictBadge");
    badge.textContent = `${res.status} ${res.data.decision || "ERR"}`;
    badge.className = res.data.allow ? "pill pill-ready" : "pill pill-locked";

    const vBox = document.getElementById("verdictBox");
    clearEl(vBox);
    addRow(
      vBox,
      method + " " + reqPath,
      res.data.allow ? "PERMITTED (200)" : "BLOCKED (" + res.status + ")",
      Boolean(res.data.allow),
      res.data.reason + (res.data.matchedPolicy ? " | Policy: " + res.data.matchedPolicy.name : "")
    );
    showToast(res.data.decision + " (" + res.status + ")", !res.data.allow);
    await refreshDashboard();
  });

  document.getElementById("newPolicyForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = document.getElementById("polName").value.trim();
    const pathPrefix = document.getElementById("polPrefix").value.trim();
    const allowedRoles = document.getElementById("polRoles").value.split(",").map((s) => s.trim()).filter(Boolean);
    const requireDeviceTrust = document.getElementById("polDevice").checked;

    const res = await apiCall("/api/policies", {
      method: "POST",
      body: JSON.stringify({ name, pathPrefix, allowedRoles, requireDeviceTrust }),
    });
    if (!res.ok) {
      showToast(res.data.error || "Failed to save policy", true);
      return;
    }
    showToast("Zero-Trust policy saved to SQLite WAL", false);
    await refreshDashboard();
  });

  document.getElementById("refreshAuditBtn").addEventListener("click", refreshDashboard);
  updateSessionUI();
  if (jwt) refreshDashboard();
})();
