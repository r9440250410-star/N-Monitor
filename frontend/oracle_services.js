/* ============================================================================
 * Oracle Service's Module (frontend/oracle_services.js)
 *   - Functions (Applications, Functions, Monitoring metrics)
 *   - Container Registry / OCIR (Repositories, Images & Tags)
 *   - Streaming (Streams | Stream pools | Kafka connect configurations | Connectors)
 *   - Queue (Details | Messages | Messages in DLQ | Channels | Monitoring | Tags)
 *   - Kubernetes (OKE Clusters, Node Pools, Virtual Node Pools, Networking, Add-ons)
 * Zero mock data. Matches N-Monitor .vcn-group-card / .sub-group-card / .inner-tabs UI.
 * ============================================================================ */

// Uses standard N-Monitor .line-section + .table-wrap tables (matching VCN Details)

let oracleServicesData = {
  sync_info: { last_sync_at: null, next_sync_at: null, sync_interval_minutes: 60, is_syncing: false, last_error: "" },
  summary: { functions_apps: 0, functions_total: 0, container_instances: 0, ocir_repos: 0, artifact_repos: 0, stream_pools: 0, streams: 0, kafka_connect_configs: 0, connectors: 0, queues: 0, total: 0 },
  functions_apps: [],
  container_instances: [],
  ocir_repos: [],
  artifact_repos: [],
  stream_pools: [],
  streams: [],
  kafka_connect_configs: [],
  connectors: [],
  queues: []
};

let activeOsTab = sessionStorage.getItem("nmon_os_tab") || "functions";
let osStreamSubTab = sessionStorage.getItem("nmon_os_stream_subtab") || "streams";
let osTenancyFilter = "ALL";
let osRegionFilter = "ALL";
let osCompartmentFilter = "ALL";
let osStateFilter = "ALL";
let osSearchFilter = "";
let expandedOsItems = new Set();
let osInnerTab = {};
let isOsSyncing = false;

async function syncOracleServicesNow() {
  if (isOsSyncing) return;
  isOsSyncing = true;
  try {
    renderOracleServicesControlsAndBody(false);
    const reg = (osTenancyFilter !== "ALL" && osRegionFilter) ? osRegionFilter : "ALL";
    const qs = `?tenancy_id=${encodeURIComponent(osTenancyFilter)}&region=${encodeURIComponent(reg)}`;
    const jobs = [fetch(`${API_BASE}/oracle-services/oci/sync${qs}`, { method: "POST" }).then(r => r.ok ? r.json() : null)];
    if (activeOsTab === "kubernetes") {
      jobs.push(fetch(`${API_BASE}/connectivity/sync${qs}`, { method: "POST" }).then(r => r.ok ? r.json() : null));
    }
    const [osRes, ccRes] = await Promise.all(jobs);
    if (osRes) oracleServicesData = osRes;
    if (ccRes && typeof ccData !== "undefined") ccData = ccRes;
    if (typeof showFwToast === "function") showFwToast("Oracle Service's synced successfully");
  } catch (_) {
  } finally {
    isOsSyncing = false;
    try { renderOracleServicesControlsAndBody(false); } catch (_) {}
  }
}
let okeMonHoursByCluster = {};
let okeMonDataByCluster = {};
let okeMonLoading = {};

const OKE_WIN_OPTIONS = [
  { h: 1, lbl: "1h" },
  { h: 6, lbl: "6h" },
  { h: 24, lbl: "24h" },
  { h: 168, lbl: "7d" },
  { h: 360, lbl: "15d" },
  { h: 720, lbl: "30d" }
];

function _okeSafeId(clusterId) {
  return String(clusterId || "").replace(/[^a-zA-Z0-9_-]/g, "_");
}

function _okeFilterSeriesByHours(rawSeries, hrs) {
  const cutoffSec = Math.floor(Date.now() / 1000) - Math.round(hrs * 3600);
  const out = {};
  Object.keys(rawSeries || {}).forEach(k => {
    out[k] = _okeToSparkSeries(rawSeries[k]).filter(p => !p.timestamp || p.timestamp >= cutoffSec);
  });
  return out;
}

function _okeRenderChartsGridHtml(c, rawSeries, selHrs) {
  const om = c.oke_metrics || {};
  const allNodes = (c.node_pools || []).flatMap(np => np.nodes || []);
  const nodeCpus = allNodes.map(n => n.cpu_percent).filter(v => v !== null && v !== undefined).map(Number);
  const nodeMems = allNodes.map(n => n.memory_percent).filter(v => v !== null && v !== undefined).map(Number);
  const avgCpu = nodeCpus.length ? Math.round((nodeCpus.reduce((a, b) => a + b, 0) / nodeCpus.length) * 10) / 10 : 0;
  const avgMem = nodeMems.length ? Math.round((nodeMems.reduce((a, b) => a + b, 0) / nodeMems.length) * 10) / 10 : 0;
  const latMs = Number(om.api_server_latency_ms || 0);
  const unsched = Number(om.unschedulable_pods || 0);
  const winLabel = OKE_WIN_OPTIONS.find(r => r.h === selHrs)?.lbl || `${selHrs}h`;
  const sr = _okeFilterSeriesByHours(rawSeries, selHrs);
  const diskVals = (sr.node_disk_iops_avg || []).filter(p => p.value !== null && p.value !== undefined);
  const netVals = (sr.node_net_bytes_avg || []).filter(p => p.value !== null && p.value !== undefined);
  const curDisk = diskVals.length ? diskVals[diskVals.length - 1].value : 0;
  const curNet = netVals.length ? netVals[netVals.length - 1].value : 0;
  return `
    <div style="display:grid;grid-template-columns:repeat(3, minmax(0, 1fr));gap:12px;">
      ${renderFwSparkChartSvg("Worker Nodes CPU Trend", `Local DB (${winLabel} Saved)`, sr.node_cpu_avg, [], avgCpu, "%", "#0ea5e9", { inlineSub: true })}
      ${renderFwSparkChartSvg("Worker Nodes Memory Trend", `Local DB (${winLabel} Saved)`, sr.node_mem_avg, [], avgMem, "%", "#8b5cf6", { inlineSub: true })}
      ${renderFwSparkChartSvg("Worker Nodes Disk Read IOPS", `Local DB (${winLabel} Saved)`, sr.node_disk_iops_avg, [], curDisk, " IOPS", "#14b8a6", { inlineSub: true })}
      ${renderFwSparkChartSvg("Worker Nodes Network In", `Local DB (${winLabel} Saved)`, sr.node_net_bytes_avg, [], curNet, " B/s", "#6366f1", { inlineSub: true })}
      ${renderFwSparkChartSvg("API Server Requests", `Local DB (${winLabel} Saved)`, sr.api_server_requests, [], om.api_server_requests ?? 0, "", "#16a34a", { inlineSub: true })}
      ${renderFwSparkChartSvg("API Server Latency", `Local DB (${winLabel} Saved)`, sr.api_server_latency_ms, [], latMs, " ms", "#d97706", { inlineSub: true })}
      ${renderFwSparkChartSvg("Unschedulable Pods", `Local DB (${winLabel} Saved)`, sr.unschedulable_pods, [], unsched, "", "#dc2626", { inlineSub: true })}
      ${renderFwSparkChartSvg("API Server Responses", `Local DB (${winLabel} Saved)`, sr.api_server_responses, [], om.api_server_responses ?? 0, "", "#0ea5e9", { inlineSub: true })}
    </div>`;
}

function setOkeMonHours(clusterId, hrs) {
  okeMonHoursByCluster[clusterId] = hrs;
  const sId = _okeSafeId(clusterId);
  const winBar = document.getElementById(`okeMonWinBar_${sId}`);
  if (winBar) {
    winBar.querySelectorAll(".snmp-win-btn").forEach(btn => {
      btn.classList.toggle("active", Number(btn.getAttribute("data-hrs")) === hrs);
    });
  }
  const chartsEl = document.getElementById(`okeMonCharts_${sId}`);
  const cached = okeMonDataByCluster[clusterId];
  const cluster = (typeof ccData !== "undefined" ? (ccData.kubernetes_clusters || []) : []).find(x => x.id === clusterId);
  if (chartsEl && cached && cached.series && cluster) {
    chartsEl.innerHTML = _okeRenderChartsGridHtml(cluster, cached.series, hrs);
    return;
  }
  fetchOkeMonHistory(clusterId);
}

async function fetchOkeMonHistory(clusterId) {
  if (okeMonLoading[clusterId]) return;
  okeMonLoading[clusterId] = true;
  try {
    const res = await fetch(`${API_BASE}/connectivity/oci/oke/metrics?cluster_id=${encodeURIComponent(clusterId)}&hours=720`);
    if (res.ok) {
      okeMonDataByCluster[clusterId] = await res.json();
    }
  } catch (_) {}
  okeMonLoading[clusterId] = false;
  const sId = _okeSafeId(clusterId);
  const chartsEl = document.getElementById(`okeMonCharts_${sId}`);
  const cached = okeMonDataByCluster[clusterId];
  const cluster = (typeof ccData !== "undefined" ? (ccData.kubernetes_clusters || []) : []).find(x => x.id === clusterId);
  if (chartsEl && cached && cached.series && cluster) {
    const selHrs = okeMonHoursByCluster[clusterId] || 6;
    chartsEl.innerHTML = _okeRenderChartsGridHtml(cluster, cached.series, selHrs);
  }
}

function _okeToSparkSeries(pts) {
  return (pts || []).map(p => {
    const rawTs = p && p.ts ? String(p.ts) : "";
    const dt = rawTs ? new Date(rawTs) : null;
    const unixSec = dt && !Number.isNaN(dt.getTime()) ? Math.floor(dt.getTime() / 1000) : 0;
    const fullStr = rawTs ? formatUtc(rawTs) : "";
    const shortStr = dt && !Number.isNaN(dt.getTime())
      ? dt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
      : "";
    return {
      timestamp: unixSec,
      value: p ? p.val : null,
      time_str: fullStr,
      time_short: shortStr
    };
  });
}

const ORACLE_SERVICES_TABS = [
  { id: "functions", label: "Functions" },
  { id: "kubernetes", label: "Kubernetes clusters (OKE)" },
  { id: "container_instances", label: "Container instances" },
  { id: "ocir", label: "Container registry" },
  { id: "artifact_registry", label: "Artifact registry" },
  { id: "streaming", label: "Streaming" },
  { id: "queue", label: "Queue" }
];

function _osKvGrid(pairs, title = "Details", rightHtml = "") {
  return `
    <div class="line-section inst-card-net">
      <div class="line-section-head">
        <span style="color:var(--vcn-accent);">${escapeHtml(title)}</span>
        ${rightHtml}
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr>${pairs.map(([lbl]) => `<th>${escapeHtml(lbl)}</th>`).join("")}</tr></thead>
          <tbody><tr>${pairs.map(([, valHtml]) => `<td>${valHtml}</td>`).join("")}</tr></tbody>
        </table>
      </div>
    </div>`;
}

async function fetchOracleServicesData(reRender = true) {
  try {
    const res = await fetch(`${API_BASE}/oracle-services/oci?_ts=${Date.now()}`, { cache: "no-store" });
    if (res.ok) {
      oracleServicesData = await res.json();
    }
  } catch (e) {
    // ignore
  } finally {
    if (reRender && typeof currentPage !== "undefined" && currentPage === "Oracle Services") {
      renderPage(false);
    }
  }
}

function setOsTab(tabId) {
  activeOsTab = tabId;
  sessionStorage.setItem("nmon_os_tab", tabId);
  osCompartmentFilter = "ALL";
  osStateFilter = "ALL";
  renderOracleServicesControlsAndBody(true);
}

function setOsStreamSubTab(subId) {
  osStreamSubTab = subId;
  sessionStorage.setItem("nmon_os_stream_subtab", subId);
  renderOracleServicesBodyOnly(true);
}

function toggleOsItem(key) {
  const isOpen = expandedOsItems.has(key);
  if (isOpen) expandedOsItems.delete(key);
  else expandedOsItems.add(key);
  const card = Array.from(document.querySelectorAll(".os-item-card")).find(el => el.getAttribute("data-os-item") === key);
  if (card) {
    card.classList.toggle("expanded", !isOpen);
    return;
  }
  renderOracleServicesBodyOnly(false);
}

function setOsInnerTab(id, tKey) {
  osInnerTab[id] = tKey;
  renderOracleServicesBodyOnly(false);
}

function expandAllOracleServices() {
  if (activeOsTab === "kubernetes" && typeof ccData !== "undefined") {
    (ccData.kubernetes_clusters || []).forEach(c => {
      expandedOkeClusters.add(c.id);
      (c.node_pools || []).forEach(np => expandedOkeNodePools.add(`${c.id}::${np.id}`));
      (c.virtual_node_pools || []).forEach(vp => expandedOkeNodePools.add(`vnp::${c.id}::${vp.id}`));
    });
  } else {
    document.querySelectorAll(".os-item-card").forEach(el => {
      const k = el.getAttribute("data-os-item");
      if (k) expandedOsItems.add(k);
    });
  }
  renderOracleServicesBodyOnly(false);
}

function collapseAllOracleServices() {
  if (activeOsTab === "kubernetes" && typeof expandedOkeClusters !== "undefined") {
    expandedOkeClusters.clear();
    expandedOkeNodePools.clear();
  } else {
    expandedOsItems.clear();
  }
  renderOracleServicesBodyOnly(false);
}

function renderOracleServicesModule(container, stageClass) {
  const si = oracleServicesData.sync_info || {};
  container.innerHTML = `
    <div class="${stageClass}" style="display:flex;flex-direction:column;flex:1;min-height:0;">
      <div class="sync-bar">
        <div class="sync-meta">
          <span class="sync-chip"><span class="dot-indicator" style="background-color:#10b981;"></span>Last Sync: ${escapeHtml(formatUtc(si.last_sync_at))}</span>
        </div>
        <div class="sync-controls" id="osSyncControlsBar"></div>
      </div>
      <div class="net-tabs" id="osTabsBar"></div>
      <div class="tab-toolbar" id="osFilterToolbar"></div>
      <div id="osTabBody" style="flex:1;display:flex;flex-direction:column;"></div>
    </div>
  `;
  renderOracleServicesControlsAndBody(false);
}

function _osLocPills(item) {
  const comp = item && item.compartment_name && item.compartment_name !== "-" ? `<span class="color-pill pill-comp">${escapeHtml(item.compartment_name)}</span>` : "";
  const regVal = item ? (item.region || item.home_region || "") : "";
  const reg = regVal && regVal !== "-" ? `<span class="color-pill pill-neutral">${escapeHtml(regVal)}</span>` : "";
  return `${comp}${reg}`;
}

function _osRenderTagsHtml(obj) {
  const ft = Object.entries(obj.freeform_tags || {});
  const dt = Object.entries(obj.defined_tags || {});
  if (!ft.length && !dt.length) return `<div class="empty-state" style="padding:14px;">No tags attached.</div>`;
  return `<div class="table-wrap"><table><thead><tr><th>Namespace / Type</th><th>Key</th><th>Value</th></tr></thead><tbody>${ft.map(([k, v]) => `<tr><td>Freeform</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`).join("")}${dt.flatMap(([ns, o]) => Object.entries(o || {}).map(([k, v]) => `<tr><td>${escapeHtml(ns)}</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`)).join("")}</tbody></table></div>`;
}

function renderOkeClusterCard(c) {
  const isOpen = expandedOkeClusters.has(c.id);
  const curTab = okeInnerTab[c.id] || "details";
  const nps = c.node_pools || [];
  const vnps = c.virtual_node_pools || [];
  const addons = c.addons || [];
  const wrs = c.work_requests || [];
  const kPods = c.k8s_pods || [];
  const kDeps = c.k8s_deployments || [];
  const eps = c.endpoints || {};
  const freeTags = c.freeform_tags || {};
  const defTags = c.defined_tags || {};
  const freeKeys = Object.keys(freeTags);
  const defCount = Object.values(defTags).reduce((s, ns) => s + Object.keys(ns || {}).length, 0);
  const totalTags = freeKeys.length + defCount;
  const kTabBtn = (tId, label, cnt = null) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setOkeInnerTab('${escapeAttr(c.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span>${cnt !== null ? `<span class="tab-count">${cnt}</span>` : ""}</button>`;

  let panelHtml = "";
  if (curTab === "details") {
    panelHtml = `
      <div class="vcn-group-list" style="gap:10px;">
        ${_osKvGrid([
          ["Cluster Status", statePillHtml(c.lifecycle_state)],
          ["Node Pools", String(nps.length)],
          ["Cluster ID", formatOcidCopy(c.id)],
          ["Compartment", `<span class="color-pill pill-comp">${escapeHtml(c.compartment_name)}</span>`],
          ["Kubernetes Version", `<span class="color-pill pill-vcn">${escapeHtml(c.kubernetes_version)}</span>`],
          ["Available Upgrades", escapeHtml((c.available_kubernetes_upgrades || []).join(", ") || "Version up-to-date")],
          ["Cluster Type", `<span class="color-pill pill-rt">${escapeHtml(c.cluster_type)}</span>`],
          ["Secrets Encryption", escapeHtml(c.kms_key_id || "Oracle-managed")],
          ["Image Verification", c.image_policy_enabled ? `<span class="status-pill status-enabled">Enabled</span>` : `<span class="color-pill pill-neutral">Disabled</span>`],
          ["Launched", escapeHtml(formatUtc(c.time_created))],
          ["Created By", escapeHtml(c.created_by || "-")],
          ["Region", escapeHtml(c.region || "-")]
        ], "Cluster Details", statePillHtml(c.lifecycle_state))}
        ${_osKvGrid([
          ["VCN Name", `<span class="color-pill pill-vcn">${escapeHtml(c.vcn_name || "-")}</span>`],
          ["VCN ID", formatOcidCopy(c.vcn_id)],
          ["Network Type", `<span class="color-pill pill-rt">${escapeHtml(c.cni_type || "FLANNEL_OVERLAY")}</span>`],
          ["Services CIDR", escapeHtml(c.services_cidr || "-")],
          ["Pods CIDR", escapeHtml(c.pods_cidr || "-")],
          ["Endpoint Subnet", `<span class="color-pill pill-subnet">${escapeHtml(c.endpoint_subnet_name || "-")}</span>`],
          ["Private IPv4 Endpoint", escapeHtml(eps.private_endpoint || "-")],
          ["Public Endpoint", escapeHtml(eps.public_endpoint || "-")],
          ["Endpoint NSGs", (c.endpoint_nsg_names || []).map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") || "Not enabled"],
          ["Service LB Subnets", (c.service_lb_subnet_names || []).map(s => `<span class="color-pill pill-subnet">${escapeHtml(s)}</span>`).join(" ") || "-"]
        ], "Network Information", `<span class="color-pill pill-vcn">${escapeHtml(c.cni_type || "FLANNEL_OVERLAY")}</span>`)}
      </div>`;
  } else if (curTab === "node_pools") {
    panelHtml = nps.length === 0
      ? `<div class="empty-state" style="padding:18px;">No Node Pools configured in this OKE cluster.</div>`
      : `<div class="sub-group-list" style="gap:11px;">${nps.map(np => {
          const npKey = `${c.id}::${np.id}`;
          const npOpen = expandedOkeNodePools.has(npKey);
          const nodes = np.nodes || [];
          const nodeRows = nodes.map(nd => `
            <tr>
              <td>${escapeHtml(nd.name)}</td>
              <td>${escapeHtml(nd.private_ip)}</td>
              <td>${escapeHtml(nd.public_ip)}</td>
              <td><span class="color-pill pill-subnet">${nd.cpu_percent !== null && nd.cpu_percent !== undefined ? `${nd.cpu_percent}%` : "-"}</span></td>
              <td><span class="color-pill pill-vcn">${nd.memory_percent !== null && nd.memory_percent !== undefined ? `${nd.memory_percent}%` : "-"}</span></td>
              <td>${nd.load_average !== null && nd.load_average !== undefined ? nd.load_average : "-"}</td>
              <td>${nd.disk_read_iops !== null && nd.disk_read_iops !== undefined ? `${nd.disk_read_iops} / ${nd.disk_write_iops ?? 0}` : "-"}</td>
              <td>${nd.net_in_kbps !== null && nd.net_in_kbps !== undefined ? `${nd.net_in_kbps} / ${nd.net_out_kbps ?? 0}` : "-"}</td>
              <td><span class="color-pill pill-subnet">${escapeHtml(nd.subnet_name)}</span></td>
              <td>${escapeHtml(nd.availability_domain)}</td>
              <td>${escapeHtml(nd.fault_domain)}</td>
              <td>${escapeHtml(nd.kubernetes_version)}</td>
              <td>${statePillHtml(nd.lifecycle_state)}</td>
            </tr>`).join("");
          return `
            <div class="sub-group-card oke-np-card ${npOpen ? "expanded" : ""}" data-oke-np="${escapeAttr(npKey)}">
              <button type="button" class="sub-group-header" onclick="toggleOkeNodePool('${escapeAttr(npKey)}')">
                <div class="vcn-group-left">
                  ${chevronSvg()}
                  <span class="vcn-group-title">${escapeHtml(np.name)}</span>
                  <span class="color-pill pill-vcn">${escapeHtml(np.node_shape)}</span>
                  ${np.ocpus ? `<span class="color-pill pill-rt">${np.ocpus} OCPU / ${np.memory_in_gbs || "-"} GB</span>` : ""}
                </div>
                <div class="vcn-group-right">
                  <span class="color-pill pill-subnet">${nodes.length} Node(s)</span>
                  <span class="color-pill pill-neutral">${escapeHtml(np.kubernetes_version)}</span>
                  ${statePillHtml(np.lifecycle_state)}
                </div>
              </button>
              <div class="sub-group-body">
                ${_osKvGrid([
                  ["Node Pool OCID", formatOcidCopy(np.id)],
                  ["Boot Volume", np.boot_volume_size_in_gbs ? `${np.boot_volume_size_in_gbs} GB` : "-"],
                  ["Target Size", String(np.node_count ?? nodes.length)],
                  ["Subnets", (np.subnet_names || []).map(s => `<span class="color-pill pill-subnet">${escapeHtml(s)}</span>`).join(" ") || "-"],
                  ["NSGs", (np.nsg_names || []).map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") || "None"],
                  ["State", statePillHtml(np.lifecycle_state)]
                ])}
                ${nodes.length === 0
                  ? `<div class="empty-state" style="padding:12px;margin-top:10px;">No active worker nodes in this node pool.</div>`
                  : `<div class="table-wrap" style="margin-top:10px;"><table><thead><tr><th>Node Name</th><th>Private IP</th><th>Public IP</th><th>CPU %</th><th>Memory %</th><th>Load Avg</th><th>Disk IOPS (R/W)</th><th>Net KB/s (In/Out)</th><th>Subnet</th><th>AD</th><th>Fault Domain</th><th>K8s Version</th><th>State</th></tr></thead><tbody>${nodeRows}</tbody></table></div>`}
              </div>
            </div>`;
        }).join("")}</div>`;
  } else if (curTab === "virtual_pools") {
    panelHtml = vnps.length === 0
      ? `<div class="empty-state" style="padding:18px;">No Virtual Node Pools configured in this cluster.</div>`
      : `<div class="sub-group-list" style="gap:11px;">${vnps.map(vp => {
          const vnpKey = `vnp::${c.id}::${vp.id}`;
          const vnpOpen = expandedOkeNodePools.has(vnpKey);
          return `
            <div class="sub-group-card oke-vnp-card ${vnpOpen ? "expanded" : ""}" data-oke-vnp="${escapeAttr(vnpKey)}">
              <button type="button" class="sub-group-header" onclick="toggleOkeVnp('${escapeAttr(vnpKey)}')">
                <div class="vcn-group-left">
                  ${chevronSvg()}
                  <span class="vcn-group-title">${escapeHtml(vp.display_name)}</span>
                  <span class="color-pill pill-vcn">${escapeHtml(vp.pod_shape)}</span>
                </div>
                <div class="vcn-group-right">
                  <span class="color-pill pill-subnet">${vp.size ?? 0} Virtual Node(s)</span>
                  ${statePillHtml(vp.lifecycle_state)}
                </div>
              </button>
              <div class="sub-group-body">
                ${_osKvGrid([
                  ["Virtual Node Pool", escapeHtml(vp.display_name)],
                  ["OCID", formatOcidCopy(vp.id)],
                  ["Pod Shape", escapeHtml(vp.pod_shape)],
                  ["Pod Subnet", `<span class="color-pill pill-subnet">${escapeHtml(vp.pod_subnet)}</span>`],
                  ["Size", String(vp.size ?? "-")],
                  ["Created", escapeHtml(formatUtc(vp.time_created))],
                  ["State", statePillHtml(vp.lifecycle_state)]
                ])}
              </div>
            </div>`;
        }).join("")}</div>`;
  } else if (curTab === "addons") {
    panelHtml = addons.length === 0
      ? `<div class="empty-state" style="padding:18px;">No cluster addons reported.</div>`
      : `<div class="table-wrap"><table><thead><tr><th>Addon Name</th><th>Installed Version</th><th>State</th><th>Error</th></tr></thead><tbody>${addons.map(a => `
          <tr>
            <td>${escapeHtml(a.name)}</td>
            <td><span class="color-pill pill-vcn">${escapeHtml(a.current_installed_version)}</span></td>
            <td>${statePillHtml(a.lifecycle_state)}</td>
            <td>${escapeHtml(a.error_message || "-")}</td>
          </tr>`).join("")}</tbody></table></div>`;
  } else if (curTab === "networking") {
    panelHtml = _osKvGrid([
      ["CNI Type", `<span class="color-pill pill-vcn">${escapeHtml(c.cni_type || "FLANNEL_OVERLAY")}</span>`],
      ["Public Endpoint", escapeHtml(eps.public_endpoint || "-")],
      ["Private Endpoint", escapeHtml(eps.private_endpoint || "-")],
      ["VCN Hostname", escapeHtml(eps.vcn_hostname_endpoint || "-")],
      ["Endpoint Subnet", `<span class="color-pill pill-subnet">${escapeHtml(c.endpoint_subnet_name || "-")}</span>`],
      ["Public IP", c.endpoint_public_ip_enabled ? `<span class="color-pill pill-gw">Enabled</span>` : "Disabled"],
      ["Endpoint NSGs", (c.endpoint_nsg_names || []).map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") || "None"],
      ["Service LB Subnets", (c.service_lb_subnet_names || []).map(s => `<span class="color-pill pill-subnet">${escapeHtml(s)}</span>`).join(" ") || "-"],
      ["Pods CIDR", escapeHtml(c.pods_cidr || "-")],
      ["Services CIDR", escapeHtml(c.services_cidr || "-")]
    ]);
  } else if (curTab === "monitoring") {
    const om = c.oke_metrics || {};
    const selHrs = okeMonHoursByCluster[c.id] || 6;
    const sId = _okeSafeId(c.id);
    const cached = okeMonDataByCluster[c.id];
    if (!cached) {
      setTimeout(() => fetchOkeMonHistory(c.id), 0);
    }
    const allNodes = (c.node_pools || []).flatMap(np => np.nodes || []);
    const nodeCpus = allNodes.map(n => n.cpu_percent).filter(v => v !== null && v !== undefined).map(Number);
    const nodeMems = allNodes.map(n => n.memory_percent).filter(v => v !== null && v !== undefined).map(Number);
    const avgCpu = nodeCpus.length ? Math.round((nodeCpus.reduce((a, b) => a + b, 0) / nodeCpus.length) * 10) / 10 : 0;
    const avgMem = nodeMems.length ? Math.round((nodeMems.reduce((a, b) => a + b, 0) / nodeMems.length) * 10) / 10 : 0;
    const latMs = Number(om.api_server_latency_ms || 0);
    const unsched = Number(om.unschedulable_pods || 0);
    const isOnline = String(c.lifecycle_state || "").toUpperCase() === "ACTIVE";
    const winLabel = OKE_WIN_OPTIONS.find(r => r.h === selHrs)?.lbl || `${selHrs}h`;

    const gaugesHtml = `
      <div class="fw-gauge-grid" style="margin-bottom:10px;">
        ${renderFwDonutGaugeSvg("Worker Nodes CPU", avgCpu, isOnline, "%", `${allNodes.length} Node(s)`, "", [
          { label: "Avg CPU", value: nodeCpus.length ? `${avgCpu}%` : "-", color: "#0ea5e9" },
          { label: "Active Nodes", value: String(allNodes.length), color: "#16a34a" }
        ])}
        ${renderFwDonutGaugeSvg("Worker Nodes Memory", avgMem, isOnline, "%", "Cluster RAM", "", [
          { label: "Avg Memory", value: nodeMems.length ? `${avgMem}%` : "-", color: "#8b5cf6" },
          { label: "Node Pools", value: String((c.node_pools || []).length), color: "#0ea5e9" }
        ])}
        ${renderFwDonutGaugeSvg("API Server Latency", Math.min(100, latMs > 0 ? Math.max(8, Math.round((latMs / 250) * 100)) : 0), isOnline, " ms", "Control Plane", `${latMs}`, [
          { label: "Avg Latency", value: om.api_server_latency_ms !== null && om.api_server_latency_ms !== undefined ? `${latMs} ms` : "-", color: "#0ea5e9" },
          { label: "Requests (1h)", value: String(om.api_server_requests ?? "-"), color: "#16a34a" }
        ])}
        ${renderFwDonutGaugeSvg("Unschedulable Pods", Math.min(100, unsched > 0 ? Math.max(12, unsched * 10) : 0), isOnline, "", "Pod Scheduling", String(unsched), [
          { label: "Pending Pods", value: String(om.unschedulable_pods ?? 0), color: unsched > 0 ? "#dc2626" : "#16a34a" },
          { label: "Responses (1h)", value: String(om.api_server_responses ?? "-"), color: "#0ea5e9" }
        ])}
      </div>`;

    const winBarHtml = `
      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
        <span style="font-size:15.5px;color:var(--text-muted);">Metrics History Window (Local OKE DB · 30d Retention)</span>
        <div class="snmp-win-bar" id="okeMonWinBar_${sId}">
          ${OKE_WIN_OPTIONS.map(r => `<button type="button" class="snmp-win-btn ${selHrs === r.h ? "active" : ""}" data-hrs="${r.h}" onclick="event.stopPropagation();setOkeMonHours('${escapeAttr(c.id)}',${r.h})">${r.lbl}</button>`).join("")}
        </div>
      </div>`;

    const chartsHtml = cached && cached.series
      ? _okeRenderChartsGridHtml(c, cached.series, selHrs)
      : `<div class="empty-state" style="padding:18px;">Loading ${winLabel} local OKE metrics history...</div>`;

    panelHtml = `<div class="vcn-group-list" style="gap:10px;">${gaugesHtml}${winBarHtml}<div id="okeMonCharts_${sId}">${chartsHtml}</div></div>`;
  } else if (curTab === "workloads") {
    const depHtml = !kDeps.length
      ? `<div class="empty-state" style="padding:14px;">No Deployments found (or cluster API unreachable).</div>`
      : `<div class="table-wrap"><table><thead><tr><th>Namespace</th><th>Deployment</th><th>Ready / Desired</th><th>Available</th><th>Updated</th></tr></thead><tbody>${kDeps.map(dp => `<tr><td><span class="color-pill pill-comp">${escapeHtml(dp.namespace)}</span></td><td>${escapeHtml(dp.name)}</td><td><span class="color-pill ${dp.ready < dp.desired ? "pill-nsg" : "pill-subnet"}">${dp.ready} / ${dp.desired}</span></td><td>${dp.available}</td><td>${dp.updated}</td></tr>`).join("")}</tbody></table></div>`;
    const podHtml = !kPods.length
      ? `<div class="empty-state" style="padding:14px;">No Pods found (or cluster API unreachable).</div>`
      : `<div class="table-wrap"><table><thead><tr><th>Namespace</th><th>Pod Name</th><th>Status</th><th>Ready</th><th>Restarts</th><th>Node</th><th>Pod IP</th></tr></thead><tbody>${kPods.map(pd => {
          const bad = !["Running", "Succeeded"].includes(pd.status) || pd.restarts > 0;
          return `<tr><td><span class="color-pill pill-comp">${escapeHtml(pd.namespace)}</span></td><td>${escapeHtml(pd.name)}</td><td><span class="status-pill ${bad ? "status-warning" : "status-enabled"}">${escapeHtml(pd.status)}</span></td><td>${escapeHtml(pd.ready)}</td><td>${pd.restarts}</td><td>${escapeHtml(pd.node_name)}</td><td>${escapeHtml(pd.pod_ip)}</td></tr>`;
        }).join("")}</tbody></table></div>`;
    panelHtml = `
      <div class="vcn-group-list" style="gap:10px;">
        <div class="line-section inst-card-net"><div class="line-section-head"><span>Deployments (${kDeps.length})</span></div>${depHtml}</div>
        <div class="line-section inst-card-net"><div class="line-section-head"><span>Pods (${kPods.length})</span></div>${podHtml}</div>
      </div>`;
  } else if (curTab === "image_verification") {
    const keys = c.image_policy_keys || [];
    panelHtml = _osKvGrid([
      ["Image Verification Policy", c.image_policy_enabled ? `<span class="status-pill status-enabled">Enabled</span>` : `<span class="color-pill pill-neutral">Disabled</span>`],
      ["Signing KMS Keys", keys.length ? keys.map(k => formatOcidCopy(k)).join(" ") : "None configured"]
    ], "Image Verification");
  } else if (curTab === "work_requests") {
    panelHtml = wrs.length === 0
      ? `<div class="empty-state" style="padding:18px;">No recent work requests for this cluster.</div>`
      : `<div class="table-wrap"><table><thead><tr><th>Operation</th><th>Status</th><th>Accepted</th><th>Started</th><th>Finished</th></tr></thead><tbody>${wrs.map(w => `
          <tr>
            <td>${escapeHtml(w.operation_type)}</td>
            <td>${statePillHtml(w.status)}</td>
            <td>${escapeHtml(formatUtc(w.time_accepted))}</td>
            <td>${escapeHtml(formatUtc(w.time_started))}</td>
            <td>${escapeHtml(formatUtc(w.time_finished))}</td>
          </tr>`).join("")}</tbody></table></div>`;
  } else if (curTab === "tags") {
    const freeRows = freeKeys.map(k => `<tr><td>${escapeHtml(k)}</td><td>${escapeHtml(String(freeTags[k]))}</td></tr>`).join("");
    const defRows = [];
    Object.keys(defTags).forEach(ns => {
      Object.keys(defTags[ns] || {}).forEach(k => {
        defRows.push(`<tr><td><span class="color-pill pill-comp">${escapeHtml(ns)}</span></td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(defTags[ns][k]))}</td></tr>`);
      });
    });
    panelHtml = totalTags === 0
      ? `<div class="empty-state" style="padding:18px;">No freeform or defined tags attached to this cluster.</div>`
      : `<div style="display:flex;flex-direction:column;gap:12px;">
          ${freeKeys.length ? `<div class="kv-card"><div class="kv-card-title">Freeform Tags (${freeKeys.length})</div><div class="table-wrap"><table><thead><tr><th>Key</th><th>Value</th></tr></thead><tbody>${freeRows}</tbody></table></div></div>` : ""}
          ${defRows.length ? `<div class="kv-card"><div class="kv-card-title">Defined Tags (${defRows.length})</div><div class="table-wrap"><table><thead><tr><th>Namespace</th><th>Key</th><th>Value</th></tr></thead><tbody>${defRows.join("")}</tbody></table></div></div>` : ""}
        </div>`;
  }

  return `
    <div class="vcn-group-card oke-cluster-card ${isOpen ? "expanded" : ""}" data-oke-cluster="${escapeAttr(c.id)}">
      <button type="button" class="vcn-group-header" onclick="toggleOkeCluster('${escapeAttr(c.id)}')">
        <div class="vcn-group-left">
          ${chevronSvg()}
          ${typeof ociMonDotHtml === "function" ? ociMonDotHtml(c.id, c.display_name || c.name, "OKE Cluster") : ""}
          <span class="vcn-group-title">${escapeHtml(c.display_name)}</span>
          <span class="color-pill pill-vcn">${escapeHtml(c.kubernetes_version)}</span>
          <span class="color-pill pill-rt">${escapeHtml(c.cluster_type)}</span>
        </div>
        <div class="vcn-group-right">
          <span class="color-pill pill-subnet">${nps.length} Node Pool(s)</span>
          <span class="color-pill pill-gw">${escapeHtml(c.vcn_name)}</span>
          <span class="color-pill pill-comp">${escapeHtml(c.compartment_name)}</span>
          <span class="color-pill pill-neutral">${escapeHtml(c.region)}</span>
          ${statePillHtml(c.lifecycle_state)}
        </div>
      </button>
      <div class="vcn-group-body">
        <div class="inner-tabs" style="margin-bottom:12px;flex-wrap:wrap;">
          ${kTabBtn("details", "Details")}
          ${kTabBtn("node_pools", "Node Pools", nps.length)}
          ${kTabBtn("virtual_pools", "Virtual Node Pools", vnps.length)}
          ${kTabBtn("addons", "Addons", addons.length)}
          ${kTabBtn("workloads", "Pods & Deployments", kPods.length + kDeps.length)}
          ${kTabBtn("monitoring", "Monitoring")}
          ${kTabBtn("image_verification", "Image Verification")}
          ${kTabBtn("networking", "Networking & Endpoints")}
          ${kTabBtn("work_requests", "Work Requests", wrs.length)}
          ${kTabBtn("tags", "Tags", totalTags)}
        </div>
        <div class="tab-panel-smooth">${panelHtml}</div>
      </div>
    </div>`;
}

function renderOracleServicesControlsAndBody(animateBody) {
  const sum = oracleServicesData.summary || {};
  const okeClusters = (typeof ccData !== "undefined" && ccData.kubernetes_clusters) ? ccData.kubernetes_clusters : [];
  const allItems = [
    ...(oracleServicesData.functions_apps || []),
    ...(oracleServicesData.container_instances || []),
    ...(oracleServicesData.ocir_repos || []),
    ...(oracleServicesData.artifact_repos || []),
    ...(oracleServicesData.stream_pools || []),
    ...(oracleServicesData.streams || []),
    ...(oracleServicesData.kafka_connect_configs || []),
    ...(oracleServicesData.connectors || []),
    ...(oracleServicesData.queues || []),
    ...okeClusters
  ];

  const controlsEl = document.getElementById("osSyncControlsBar");
  if (controlsEl) {
    const tenOpts = [{ value: "ALL", label: "All Tenancies", color: "#64748b" }, ...(typeof ociTenancies !== "undefined" ? ociTenancies : []).map(t => ({ value: t.id, label: t.tenancy_name || "Tenancy", color: "#c74634" }))];
    const selTenObj = (typeof ociTenancies !== "undefined" ? ociTenancies : []).find(t => t.id === osTenancyFilter);
    const regs = osTenancyFilter === "ALL"
      ? []
      : Array.from(new Set([
          ...allItems.filter(x => x.tenancy_id === osTenancyFilter).map(x => x.region).filter(Boolean),
          ...(selTenObj && selTenObj.region ? [selTenObj.region] : [])
        ])).sort();
    const regOpts = [{ value: "ALL", label: "All Regions", color: "#64748b" }, ...regs.map(r => ({ value: r, label: r, color: "#0ea5e9" }))];
    controlsEl.innerHTML = `
      ${buildGraphicDropdown("osTen", "os_tenancy", osTenancyFilter, tenOpts, "#c74634")}
      ${osTenancyFilter !== "ALL" ? buildGraphicDropdown("osReg", "os_region", osRegionFilter, regOpts, "#0ea5e9") : ""}
      <input type="text" class="filter-input" id="osSearchBox" placeholder="Search function, repo, stream, queue, OKE..." value="${escapeHtml(osSearchFilter)}" oninput="osSearchFilter=this.value; renderOracleServicesBodyOnly(false);" />
      <button type="button" class="btn-primary" onclick="syncOracleServicesNow()" ${isOsSyncing ? "disabled" : ""}>
        ${isOsSyncing ? "Syncing Oracle Service's..." : "Sync Oracle Service's"}
      </button>
    `;
  }

  const tabsEl = document.getElementById("osTabsBar");
  if (tabsEl) {
    const cntMap = {
      functions: sum.functions_apps ?? (oracleServicesData.functions_apps || []).length,
      kubernetes: okeClusters.length,
      container_instances: sum.container_instances ?? (oracleServicesData.container_instances || []).length,
      ocir: sum.ocir_repos ?? (oracleServicesData.ocir_repos || []).length,
      artifact_registry: sum.artifact_repos ?? (oracleServicesData.artifact_repos || []).length,
      streaming: (sum.streams ?? (oracleServicesData.streams || []).length) + (sum.stream_pools ?? (oracleServicesData.stream_pools || []).length) + (sum.kafka_connect_configs ?? (oracleServicesData.kafka_connect_configs || []).length) + (sum.connectors ?? (oracleServicesData.connectors || []).length),
      queue: sum.queues ?? (oracleServicesData.queues || []).length
    };
    tabsEl.innerHTML = ORACLE_SERVICES_TABS.map(tab => `
      <button type="button" class="net-tab ${activeOsTab === tab.id ? "active" : ""}" onclick="setOsTab('${tab.id}')">
        ${tabIconSvg(tab.id)}<span>${escapeHtml(tab.label)}</span><span class="tab-count">${cntMap[tab.id] || 0}</span>
      </button>
    `).join("");
  }

  const toolbarEl = document.getElementById("osFilterToolbar");
  if (toolbarEl) {
    const tabList = activeOsTab === "functions"
      ? (oracleServicesData.functions_apps || [])
      : (activeOsTab === "container_instances"
        ? (oracleServicesData.container_instances || [])
        : (activeOsTab === "ocir"
          ? (oracleServicesData.ocir_repos || [])
          : (activeOsTab === "artifact_registry"
            ? (oracleServicesData.artifact_repos || [])
            : (activeOsTab === "streaming"
              ? [...(oracleServicesData.streams || []), ...(oracleServicesData.stream_pools || []), ...(oracleServicesData.kafka_connect_configs || []), ...(oracleServicesData.connectors || [])]
              : (activeOsTab === "kubernetes"
                ? okeClusters
                : (oracleServicesData.queues || []))))));
    const comps = ["ALL", ...Array.from(new Set(tabList.map(x => x.compartment_name).filter(Boolean))).sort()];
    const states = ["ALL", ...Array.from(new Set(tabList.map(x => x.lifecycle_state).filter(Boolean))).sort()];
    toolbarEl.innerHTML = `
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
        ${comps.length > 1 ? buildGraphicDropdown("osComp", "os_comp", osCompartmentFilter, comps.map(c => ({ value: c, label: c === "ALL" ? "All Compartments" : c, color: "var(--comp-accent)" })), "var(--comp-accent)") : ""}
        ${states.length > 1 ? buildGraphicDropdown("osState", "os_state", osStateFilter, states.map(s => ({ value: s, label: s === "ALL" ? "All States" : s, color: "#16a34a" })), "#16a34a") : ""}
      </div>
      <div style="display:flex;align-items:center;gap:6px;">
        <button type="button" class="btn-secondary" onclick="expandAllOracleServices()">Expand All</button>
        <button type="button" class="btn-secondary" onclick="collapseAllOracleServices()">Collapse All</button>
      </div>
    `;
  }

  renderOracleServicesBodyOnly(animateBody);
}

function renderOracleServicesBodyOnly(animate = false) {
  const target = document.getElementById("osTabBody");
  if (!target) return;
  const animClass = animate ? "animate-stage" : "";
  const q = osSearchFilter.trim().toLowerCase();

  const filterOs = (arr) => (arr || []).filter(x => {
    if (osTenancyFilter !== "ALL" && x.tenancy_id !== osTenancyFilter) return false;
    if (osRegionFilter !== "ALL" && x.region !== osRegionFilter) return false;
    if (osCompartmentFilter !== "ALL" && x.compartment_name !== osCompartmentFilter) return false;
    if (osStateFilter !== "ALL" && x.lifecycle_state !== osStateFilter) return false;
    if (!q) return true;
    const blob = [x.display_name, x.compartment_name, x.region, x.shape, x.stream_pool_name, x.messages_endpoint, x.kafka_bootstrap, x.source_kind, x.target_kind, x.kubernetes_version, x.vcn_name].filter(Boolean).join(" ").toLowerCase();
    return blob.includes(q);
  });

  if (activeOsTab === "functions") {
    const apps = filterOs(oracleServicesData.functions_apps);
    if (!apps.length) {
      target.innerHTML = `<div class="empty-state ${animClass}">No OCI Functions Applications found. Sync your tenancy from Settings → Accounts.</div>`;
      return;
    }
    target.innerHTML = `<div class="${animClass} vcn-group-list" style="gap:11px;">${apps.map(app => {
      const key = `fnapp::${app.id}`;
      const isOpen = expandedOsItems.has(key);
      const curTab = osInnerTab[app.id] || "details";
      const fns = app.functions || [];
      const aTabBtn = (tId, label, cnt = null) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setOsInnerTab('${escapeAttr(app.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span>${cnt !== null ? `<span class="tab-count">${cnt}</span>` : ""}</button>`;
      let pHtml = "";
      if (curTab === "details") {
        pHtml = _osKvGrid([
          ["Application Name", escapeHtml(app.display_name)],
          ["OCID", formatOcidCopy(app.id)],
          ["Shape", escapeHtml(app.shape)],
          ["VCNs", (app.vcn_names || []).map(v => `<span class="color-pill pill-vcn">${escapeHtml(v)}</span>`).join(" ")],
          ["Subnets", (app.subnet_names || []).map(s => `<span class="color-pill pill-subnet">${escapeHtml(s)}</span>`).join(" ") || "-"],
          ["NSGs", (app.nsg_names || []).map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") || "None"],
          ["Syslog URL", escapeHtml(app.syslog_url || "-")],
          ["Tracing", app.trace_enabled ? "Enabled" : "Disabled"],
          ["Compartment", `<span class="color-pill pill-comp">${escapeHtml(app.compartment_name)}</span>`],
          ["Region", escapeHtml(app.region || "-")],
          ["Created", escapeHtml(formatUtc(app.time_created))],
          ["State", statePillHtml(app.lifecycle_state)]
        ]);
      } else if (curTab === "functions_list") {
        pHtml = !fns.length
          ? `<div class="empty-state" style="padding:14px;">No Functions deployed inside this Application.</div>`
          : `<div class="vcn-group-list" style="gap:8px;">${fns.map(fn => {
              const fKey = `fn::${app.id}::${fn.id}`;
              const fOpen = expandedOsItems.has(fKey);
              return `
                <div class="sub-group-card os-item-card ${fOpen ? "expanded" : ""}" data-os-item="${escapeAttr(fKey)}">
                  <button type="button" class="sub-group-header" onclick="event.stopPropagation();toggleOsItem('${escapeAttr(fKey)}')">
                    <div class="vcn-group-left">${chevronSvg()}<span>${escapeHtml(fn.display_name)}</span><span class="color-pill pill-rt">${fn.memory_in_mbs ?? "-"} MB · ${fn.timeout_in_seconds ?? "-"}s</span></div>
                    <div class="vcn-group-right"><span class="color-pill pill-subnet">Invocations: ${fn.invocations ?? "-"}</span><span class="color-pill pill-nsg">Errors: ${fn.errors ?? "-"}</span>${statePillHtml(fn.lifecycle_state)}</div>
                  </button>
                  <div class="sub-group-body">
                    ${_osKvGrid([
                      ["Function Name", escapeHtml(fn.display_name)],
                      ["OCID", formatOcidCopy(fn.id)],
                      ["Image", `<span style="font-family:monospace;">${escapeHtml(fn.image)}</span>`],
                      ["Memory / Timeout", `${fn.memory_in_mbs ?? "-"} MB · ${fn.timeout_in_seconds ?? "-"}s`],
                      ["Invocations (1h)", String(fn.invocations ?? "-")],
                      ["Errors (1h)", String(fn.errors ?? "-")],
                      ["Throttles (1h)", String(fn.throttles ?? "-")],
                      ["Avg Duration (ms)", String(fn.duration_ms ?? "-")],
                      ["Invoke Endpoint", `<span style="font-family:monospace;">${escapeHtml(fn.invoke_endpoint)}</span>`],
                      ["State", statePillHtml(fn.lifecycle_state)]
                    ])}
                  </div>
                </div>`;
            }).join("")}</div>`;
      } else {
        pHtml = _osRenderTagsHtml(app);
      }
      return `
        <div class="vcn-group-card os-item-card ${isOpen ? "expanded" : ""}" data-os-item="${escapeAttr(key)}">
          <button type="button" class="vcn-group-header" onclick="toggleOsItem('${escapeAttr(key)}')">
            <div class="vcn-group-left">${chevronSvg()}${typeof ociMonDotHtml === "function" ? ociMonDotHtml(app.id, app.display_name, "Functions App") : ""}<span class="vcn-group-title">${escapeHtml(app.display_name)}</span><span class="color-pill pill-vcn">${fns.length} Function(s)</span></div>
            <div class="vcn-group-right"><span class="color-pill pill-subnet">${escapeHtml(app.shape)}</span>${_osLocPills(app)}${statePillHtml(app.lifecycle_state)}</div>
          </button>
          <div class="vcn-group-body">
            <div class="inner-tabs" style="margin-bottom:12px;">${aTabBtn("details", "Details")}${aTabBtn("functions_list", "Functions", fns.length)}${aTabBtn("tags", "Tags")}</div>
            <div class="tab-panel-smooth">${pHtml}</div>
          </div>
        </div>`;
    }).join("")}</div>`;
  } else if (activeOsTab === "container_instances") {
    const cis = filterOs(oracleServicesData.container_instances);
    if (!cis.length) {
      target.innerHTML = `<div class="empty-state ${animClass}">No OCI Container Instances found. Sync your tenancy from Settings → Accounts.</div>`;
      return;
    }
    target.innerHTML = `<div class="${animClass} vcn-group-list" style="gap:11px;">${cis.map(ci => {
      const key = `ci::${ci.id}`;
      const isOpen = expandedOsItems.has(key);
      const curTab = osInnerTab[ci.id] || "details";
      const cts = ci.containers || [];
      const vnics = ci.vnics || [];
      const cTabBtn = (tId, label, cnt = null) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setOsInnerTab('${escapeAttr(ci.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span>${cnt !== null ? `<span class="tab-count">${cnt}</span>` : ""}</button>`;
      let pHtml = "";
      if (curTab === "details") {
        pHtml = _osKvGrid([
          ["Container Instance", escapeHtml(ci.display_name)],
          ["OCID", formatOcidCopy(ci.id)],
          ["Shape", escapeHtml(ci.shape)],
          ["OCPUs / Memory", `${ci.ocpus ?? "-"} OCPU · ${ci.memory_in_gbs ?? "-"} GB`],
          ["CPU % (1h)", ci.cpu_percent !== null && ci.cpu_percent !== undefined ? `<span class="color-pill pill-subnet">${ci.cpu_percent}%</span>` : "-"],
          ["Memory % (1h)", ci.memory_percent !== null && ci.memory_percent !== undefined ? `<span class="color-pill pill-vcn">${ci.memory_percent}%</span>` : "-"],
          ["Availability Domain", escapeHtml(ci.availability_domain)],
          ["Fault Domain", escapeHtml(ci.fault_domain)],
          ["Subnets", vnics.map(v => `<span class="color-pill pill-subnet">${escapeHtml(v.subnet_name)}</span>`).join(" ") || "-"],
          ["Compartment", `<span class="color-pill pill-comp">${escapeHtml(ci.compartment_name)}</span>`],
          ["Region", escapeHtml(ci.region || "-")],
          ["Created", escapeHtml(formatUtc(ci.time_created))],
          ["State", statePillHtml(ci.lifecycle_state)]
        ]);
      } else if (curTab === "containers") {
        pHtml = !cts.length
          ? `<div class="empty-state" style="padding:14px;">No containers reported on this Container Instance.</div>`
          : `<div class="table-wrap"><table><thead><tr><th>Container Name</th><th>Image</th><th>CPU / RAM Limit</th><th>Exit Code</th><th>Restarts</th><th>Container OCID</th><th>State</th></tr></thead><tbody>${cts.map(ct => `<tr><td>${escapeHtml(ct.display_name)}</td><td style="font-family:monospace;">${escapeHtml(ct.image_url || "-")}</td><td>${ct.vcpus_limit ?? "-"} vCPU · ${ct.memory_limit_in_gbs ?? "-"} GB</td><td>${ct.exit_code !== null && ct.exit_code !== undefined ? ct.exit_code : "-"}</td><td>${ct.restart_count ?? 0}</td><td>${formatOcidCopy(ct.id)}</td><td>${statePillHtml(ct.lifecycle_state)}</td></tr>`).join("")}</tbody></table></div>`;
      } else {
        pHtml = _osRenderTagsHtml(ci);
      }
      return `
        <div class="vcn-group-card os-item-card ${isOpen ? "expanded" : ""}" data-os-item="${escapeAttr(key)}">
          <button type="button" class="vcn-group-header" onclick="toggleOsItem('${escapeAttr(key)}')">
            <div class="vcn-group-left">${chevronSvg()}${typeof ociMonDotHtml === "function" ? ociMonDotHtml(ci.id, ci.display_name, "Container Instance") : ""}<span class="vcn-group-title">${escapeHtml(ci.display_name)}</span><span class="color-pill pill-vcn">${escapeHtml(ci.shape)}</span></div>
            <div class="vcn-group-right">${ci.cpu_percent !== null && ci.cpu_percent !== undefined ? `<span class="color-pill pill-subnet">CPU: ${ci.cpu_percent}%</span>` : ""}${ci.memory_percent !== null && ci.memory_percent !== undefined ? `<span class="color-pill pill-vcn">Mem: ${ci.memory_percent}%</span>` : ""}<span class="color-pill pill-subnet">${cts.length} Container(s)</span>${_osLocPills(ci)}${statePillHtml(ci.lifecycle_state)}</div>
          </button>
          <div class="vcn-group-body">
            <div class="inner-tabs" style="margin-bottom:12px;">${cTabBtn("details", "Details")}${cTabBtn("containers", "Containers", cts.length)}${cTabBtn("tags", "Tags")}</div>
            <div class="tab-panel-smooth">${pHtml}</div>
          </div>
        </div>`;
    }).join("")}</div>`;
  } else if (activeOsTab === "artifact_registry") {
    const arepos = filterOs(oracleServicesData.artifact_repos);
    if (!arepos.length) {
      target.innerHTML = `<div class="empty-state ${animClass}">No OCI Artifact Registry repositories found. Sync your tenancy from Settings → Accounts.</div>`;
      return;
    }
    target.innerHTML = `<div class="${animClass} vcn-group-list" style="gap:11px;">${arepos.map(ar => {
      const key = `ar::${ar.id}`;
      const isOpen = expandedOsItems.has(key);
      const curTab = osInnerTab[ar.id] || "details";
      const arts = ar.artifacts || [];
      const aTabBtn = (tId, label, cnt = null) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setOsInnerTab('${escapeAttr(ar.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span>${cnt !== null ? `<span class="tab-count">${cnt}</span>` : ""}</button>`;
      let pHtml = "";
      if (curTab === "details") {
        pHtml = _osKvGrid([
          ["Repository Name", escapeHtml(ar.display_name)],
          ["OCID", formatOcidCopy(ar.id)],
          ["Type", `<span class="color-pill pill-vcn">${escapeHtml(ar.repository_type)}</span>`],
          ["Immutable", ar.is_immutable ? "Yes" : "No"],
          ["Artifacts Count", String(ar.artifacts_count ?? arts.length)],
          ["Description", escapeHtml(ar.description || "-")],
          ["Compartment", `<span class="color-pill pill-comp">${escapeHtml(ar.compartment_name)}</span>`],
          ["Region", escapeHtml(ar.region || "-")],
          ["Created", escapeHtml(formatUtc(ar.time_created))],
          ["State", statePillHtml(ar.lifecycle_state)]
        ]);
      } else if (curTab === "artifacts") {
        pHtml = !arts.length
          ? `<div class="empty-state" style="padding:14px;">No artifacts found in this repository.</div>`
          : `<div class="table-wrap"><table><thead><tr><th>Artifact Name</th><th>Path</th><th>Version</th><th>Size (Bytes)</th><th>SHA256</th><th>Created</th><th>State</th></tr></thead><tbody>${arts.map(ga => `<tr><td>${escapeHtml(ga.display_name)}</td><td>${escapeHtml(ga.artifact_path)}</td><td><span class="color-pill pill-rt">${escapeHtml(ga.version)}</span></td><td>${ga.size_in_bytes ?? 0}</td><td>${formatOcidCopy(ga.sha256)}</td><td>${escapeHtml(formatUtc(ga.time_created))}</td><td>${statePillHtml(ga.lifecycle_state)}</td></tr>`).join("")}</tbody></table></div>`;
      } else {
        pHtml = _osRenderTagsHtml(ar);
      }
      return `
        <div class="vcn-group-card os-item-card ${isOpen ? "expanded" : ""}" data-os-item="${escapeAttr(key)}">
          <button type="button" class="vcn-group-header" onclick="toggleOsItem('${escapeAttr(key)}')">
            <div class="vcn-group-left">${chevronSvg()}${typeof ociMonDotHtml === "function" ? ociMonDotHtml(ar.id, ar.display_name, "Artifact Registry") : ""}<span class="vcn-group-title">${escapeHtml(ar.display_name)}</span><span class="color-pill pill-vcn">${escapeHtml(ar.repository_type)}</span></div>
            <div class="vcn-group-right"><span class="color-pill pill-subnet">${arts.length} Artifact(s)</span>${_osLocPills(ar)}${statePillHtml(ar.lifecycle_state)}</div>
          </button>
          <div class="vcn-group-body">
            <div class="inner-tabs" style="margin-bottom:12px;">${aTabBtn("details", "Details")}${aTabBtn("artifacts", "Artifacts", arts.length)}${aTabBtn("tags", "Tags")}</div>
            <div class="tab-panel-smooth">${pHtml}</div>
          </div>
        </div>`;
    }).join("")}</div>`;
  } else if (activeOsTab === "ocir") {
    const repos = filterOs(oracleServicesData.ocir_repos);
    if (!repos.length) {
      target.innerHTML = `<div class="empty-state ${animClass}">No Container Registry (OCIR) repositories found. Sync your tenancy from Settings → Accounts.</div>`;
      return;
    }
    target.innerHTML = `<div class="${animClass} vcn-group-list" style="gap:11px;">${repos.map(repo => {
      const key = `ocir::${repo.id}`;
      const isOpen = expandedOsItems.has(key);
      const curTab = osInnerTab[repo.id] || "details";
      const imgs = repo.images || [];
      const rTabBtn = (tId, label, cnt = null) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setOsInnerTab('${escapeAttr(repo.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span>${cnt !== null ? `<span class="tab-count">${cnt}</span>` : ""}</button>`;
      let pHtml = "";
      if (curTab === "details") {
        pHtml = _osKvGrid([
          ["Repository Name", escapeHtml(repo.display_name)],
          ["OCID", formatOcidCopy(repo.id)],
          ["Visibility", `<span class="color-pill ${repo.is_public ? "pill-gw" : "pill-neutral"}">${repo.is_public ? "Public" : "Private"}</span>`],
          ["Immutable", repo.is_immutable ? "Yes" : "No"],
          ["Images", String(repo.image_count)],
          ["Layers", String(repo.layer_count)],
          ["Billable Size", `${repo.billable_size_in_gbs} GB`],
          ["Compartment", `<span class="color-pill pill-comp">${escapeHtml(repo.compartment_name)}</span>`],
          ["Region", escapeHtml(repo.region || "-")],
          ["Created", escapeHtml(formatUtc(repo.time_created))],
          ["State", statePillHtml(repo.lifecycle_state)]
        ]);
      } else if (curTab === "images") {
        pHtml = !imgs.length
          ? `<div class="empty-state" style="padding:14px;">No container images found in this repository.</div>`
          : `<div class="table-wrap"><table><thead><tr><th>Image Name</th><th>Tag / Version</th><th>Digest</th><th>Size</th><th>Layers</th><th>Last Pulled</th><th>Created</th><th>State</th></tr></thead><tbody>${imgs.map(im => `<tr><td>${escapeHtml(im.display_name)}</td><td><span class="color-pill pill-rt">${escapeHtml(im.version)}</span></td><td style="font-family:monospace;">${escapeHtml(String(im.digest || "-").slice(0, 24))}...</td><td>${im.size_mb} MB</td><td>${im.layers_count}</td><td>${escapeHtml(formatUtc(im.time_last_pulled))}</td><td>${escapeHtml(formatUtc(im.time_created))}</td><td>${statePillHtml(im.lifecycle_state)}</td></tr>`).join("")}</tbody></table></div>`;
      } else {
        pHtml = _osRenderTagsHtml(repo);
      }
      return `
        <div class="vcn-group-card os-item-card ${isOpen ? "expanded" : ""}" data-os-item="${escapeAttr(key)}">
          <button type="button" class="vcn-group-header" onclick="toggleOsItem('${escapeAttr(key)}')">
            <div class="vcn-group-left">${chevronSvg()}${typeof ociMonDotHtml === "function" ? ociMonDotHtml(repo.id || repo.display_name, repo.display_name, "Container Registry") : ""}<span class="vcn-group-title">${escapeHtml(repo.display_name)}</span><span class="color-pill ${repo.is_public ? "pill-gw" : "pill-neutral"}">${repo.is_public ? "Public" : "Private"}</span></div>
            <div class="vcn-group-right"><span class="color-pill pill-subnet">${repo.image_count} Image(s)</span><span class="color-pill pill-rt">${repo.billable_size_in_gbs} GB</span>${_osLocPills(repo)}${statePillHtml(repo.lifecycle_state)}</div>
          </button>
          <div class="vcn-group-body">
            <div class="inner-tabs" style="margin-bottom:12px;">${rTabBtn("details", "Details")}${rTabBtn("images", "Container Images & Tags", imgs.length)}${rTabBtn("tags", "Tags")}</div>
            <div class="tab-panel-smooth">${pHtml}</div>
          </div>
        </div>`;
    }).join("")}</div>`;
  } else if (activeOsTab === "streaming") {
    const strms = filterOs(oracleServicesData.streams);
    const pools = filterOs(oracleServicesData.stream_pools);
    const kccs = filterOs(oracleServicesData.kafka_connect_configs);
    const conns = filterOs(oracleServicesData.connectors);

    const subTabsHtml = `
      <div class="inner-tabs" style="margin-bottom:12px;flex-wrap:wrap;">
        <button type="button" class="inner-tab ${osStreamSubTab === "streams" ? "active" : ""}" onclick="setOsStreamSubTab('streams')">${tabIconSvg("streaming")}<span>Streams</span><span class="tab-count">${strms.length}</span></button>
        <button type="button" class="inner-tab ${osStreamSubTab === "stream_pools" ? "active" : ""}" onclick="setOsStreamSubTab('stream_pools')">${tabIconSvg("vcn")}<span>Stream pools</span><span class="tab-count">${pools.length}</span></button>
        <button type="button" class="inner-tab ${osStreamSubTab === "kafka_connect" ? "active" : ""}" onclick="setOsStreamSubTab('kafka_connect')">${tabIconSvg("apis")}<span>Kafka connect configurations</span><span class="tab-count">${kccs.length}</span></button>
        <button type="button" class="inner-tab ${osStreamSubTab === "connectors" ? "active" : ""}" onclick="setOsStreamSubTab('connectors')">${tabIconSvg("gateways")}<span>Connectors</span><span class="tab-count">${conns.length}</span></button>
      </div>
    `;

    let subBody = "";
    if (osStreamSubTab === "streams") {
      if (!strms.length) {
        subBody = `<div class="empty-state">No OCI Streams found. Sync your tenancy from Settings → Accounts.</div>`;
      } else {
        subBody = `<div class="vcn-group-list" style="gap:11px;">${strms.map(st => {
          const key = `strm::${st.id}`;
          const isOpen = expandedOsItems.has(key);
          const curTab = osInnerTab[st.id] || "details";
          const sTabBtn = (tId, label) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setOsInnerTab('${escapeAttr(st.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span></button>`;
          let pHtml = "";
          if (curTab === "details") {
            pHtml = _osKvGrid([
              ["Stream Name", escapeHtml(st.display_name)],
              ["OCID", formatOcidCopy(st.id)],
              ["Stream Pool", `<span class="color-pill pill-rt">${escapeHtml(st.stream_pool_name)}</span>`],
              ["Number of Partitions", String(st.partitions)],
              ["Read Throughput", `<span class="color-pill pill-subnet">${st.read_throughput_mbps ?? (st.partitions * 2)} MB/s</span>`],
              ["Write Throughput", `<span class="color-pill pill-vcn">${st.write_throughput_mbps ?? (st.partitions * 1)} MB/s</span>`],
              ["Retention", `${st.retention_in_hours} hrs`],
              ["Messages Endpoint", `<span style="font-family:monospace;">${escapeHtml(st.messages_endpoint)}</span>`],
              ["Compartment", `<span class="color-pill pill-comp">${escapeHtml(st.compartment_name)}</span>`],
              ["Region", escapeHtml(st.region || "-")],
              ["Created", escapeHtml(formatUtc(st.time_created))],
              ["Status", statePillHtml(st.lifecycle_state)]
            ]);
          } else if (curTab === "monitoring") {
            pHtml = `<div class="table-wrap"><table><thead><tr><th>Put Messages (1h)</th><th>Get Messages (1h)</th><th>Put Failures (1h)</th><th>Get Failures (1h)</th><th>Put Throttled (1h)</th></tr></thead><tbody><tr><td>${st.put_messages ?? "-"}</td><td>${st.get_messages ?? "-"}</td><td>${st.put_failures ?? "-"}</td><td>${st.get_failures ?? "-"}</td><td>${st.put_throttled ?? "-"}</td></tr></tbody></table></div>`;
          } else {
            pHtml = _osRenderTagsHtml(st);
          }
          return `
            <div class="vcn-group-card os-item-card ${isOpen ? "expanded" : ""}" data-os-item="${escapeAttr(key)}">
              <button type="button" class="vcn-group-header" onclick="toggleOsItem('${escapeAttr(key)}')">
                <div class="vcn-group-left">${chevronSvg()}${typeof ociMonDotHtml === "function" ? ociMonDotHtml(st.id, st.display_name, "Stream") : ""}<span class="vcn-group-title">${escapeHtml(st.display_name)}</span><span class="color-pill pill-rt">Pool: ${escapeHtml(st.stream_pool_name)}</span></div>
                <div class="vcn-group-right"><span class="color-pill pill-subnet">${st.partitions} Partition(s)</span><span class="color-pill pill-neutral">Read: ${st.read_throughput_mbps ?? (st.partitions * 2)} MB/s · Write: ${st.write_throughput_mbps ?? (st.partitions * 1)} MB/s</span>${_osLocPills(st)}${statePillHtml(st.lifecycle_state)}</div>
              </button>
              <div class="vcn-group-body">
                <div class="inner-tabs" style="margin-bottom:12px;">${sTabBtn("details", "Details")}${sTabBtn("monitoring", "Monitoring")}${sTabBtn("tags", "Tags")}</div>
                <div class="tab-panel-smooth">${pHtml}</div>
              </div>
            </div>`;
        }).join("")}</div>`;
      }
    } else if (osStreamSubTab === "stream_pools") {
      if (!pools.length) {
        subBody = `<div class="empty-state">No OCI Stream Pools found. Sync your tenancy from Settings → Accounts.</div>`;
      } else {
        subBody = `<div class="vcn-group-list" style="gap:11px;">${pools.map(sp => {
          const key = `spool::${sp.id}`;
          const isOpen = expandedOsItems.has(key);
          const curTab = osInnerTab[sp.id] || "details";
          const spTabBtn = (tId, label) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setOsInnerTab('${escapeAttr(sp.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span></button>`;
          let pHtml = "";
          if (curTab === "details") {
            pHtml = _osKvGrid([
              ["Stream Pool Name", escapeHtml(sp.display_name)],
              ["OCID", formatOcidCopy(sp.id)],
              ["Endpoint Type", `<span class="color-pill ${sp.is_private ? "pill-neutral" : "pill-gw"}">${sp.is_private ? "Private" : "Public"}</span>`],
              ["Compartment", `<span class="color-pill pill-comp">${escapeHtml(sp.compartment_name)}</span>`],
              ["Region", escapeHtml(sp.region || "-")],
              ["Created", escapeHtml(formatUtc(sp.time_created))],
              ["Status", statePillHtml(sp.lifecycle_state)]
            ]);
          } else if (curTab === "kafka_settings") {
            pHtml = _osKvGrid([
              ["Kafka Bootstrap Servers", `<span style="font-family:monospace;">${escapeHtml(sp.kafka_bootstrap || "-")}</span>`],
              ["Auto-Create Topics", sp.kafka_auto_create ? "Enabled" : "Disabled"],
              ["Log Retention (hrs)", String(sp.kafka_log_retention_hours ?? "-")],
              ["Default Partitions", String(sp.kafka_num_partitions ?? "-")]
            ]);
          } else if (curTab === "private_endpoint") {
            pHtml = _osKvGrid([
              ["Endpoint Type", sp.is_private ? "Private" : "Public"],
              ["VCN", escapeHtml(sp.vcn_name || "-")],
              ["Subnet", escapeHtml(sp.subnet_name || "-")],
              ["Private IP", escapeHtml(sp.private_ip || "-")],
              ["NSGs", (sp.nsg_names || []).map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") || "None"]
            ]);
          } else {
            pHtml = _osRenderTagsHtml(sp);
          }
          return `
            <div class="vcn-group-card os-item-card ${isOpen ? "expanded" : ""}" data-os-item="${escapeAttr(key)}">
              <button type="button" class="vcn-group-header" onclick="toggleOsItem('${escapeAttr(key)}')">
                <div class="vcn-group-left">${chevronSvg()}${typeof ociMonDotHtml === "function" ? ociMonDotHtml(sp.id, sp.display_name, "Stream Pool") : ""}<span class="vcn-group-title">${escapeHtml(sp.display_name)}</span><span class="color-pill ${sp.is_private ? "pill-neutral" : "pill-gw"}">${sp.is_private ? "Private" : "Public"}</span></div>
                <div class="vcn-group-right">${_osLocPills(sp)}${statePillHtml(sp.lifecycle_state)}</div>
              </button>
              <div class="vcn-group-body">
                <div class="inner-tabs" style="margin-bottom:12px;">${spTabBtn("details", "Details")}${spTabBtn("kafka_settings", "Kafka Settings")}${spTabBtn("private_endpoint", "Private Endpoint")}${spTabBtn("tags", "Tags")}</div>
                <div class="tab-panel-smooth">${pHtml}</div>
              </div>
            </div>`;
        }).join("")}</div>`;
      }
    } else if (osStreamSubTab === "kafka_connect") {
      if (!kccs.length) {
        subBody = `<div class="empty-state">No Kafka Connect Configurations found. Sync your tenancy from Settings → Accounts.</div>`;
      } else {
        subBody = `<div class="vcn-group-list" style="gap:11px;">${kccs.map(kc => {
          const key = `kcc::${kc.id}`;
          const isOpen = expandedOsItems.has(key);
          const curTab = osInnerTab[kc.id] || "details";
          const kTabBtn = (tId, label) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setOsInnerTab('${escapeAttr(kc.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span></button>`;
          const pHtml = curTab === "details"
            ? _osKvGrid([
                ["Configuration Name", escapeHtml(kc.display_name)],
                ["OCID", formatOcidCopy(kc.id)],
                ["Compartment", `<span class="color-pill pill-comp">${escapeHtml(kc.compartment_name)}</span>`],
                ["Region", escapeHtml(kc.region || "-")],
                ["Created", escapeHtml(formatUtc(kc.time_created))],
                ["Status", statePillHtml(kc.lifecycle_state)]
              ])
            : _osRenderTagsHtml(kc);
          return `
            <div class="vcn-group-card os-item-card ${isOpen ? "expanded" : ""}" data-os-item="${escapeAttr(key)}">
              <button type="button" class="vcn-group-header" onclick="toggleOsItem('${escapeAttr(key)}')">
                <div class="vcn-group-left">${chevronSvg()}${typeof ociMonDotHtml === "function" ? ociMonDotHtml(kc.id, kc.display_name, "Kafka Connect") : ""}<span class="vcn-group-title">${escapeHtml(kc.display_name)}</span></div>
                <div class="vcn-group-right">${_osLocPills(kc)}<span class="color-pill pill-neutral">${escapeHtml(formatUtc(kc.time_created))}</span>${statePillHtml(kc.lifecycle_state)}</div>
              </button>
              <div class="vcn-group-body">
                <div class="inner-tabs" style="margin-bottom:12px;">${kTabBtn("details", "Details")}${kTabBtn("tags", "Tags")}</div>
                <div class="tab-panel-smooth">${pHtml}</div>
              </div>
            </div>`;
        }).join("")}</div>`;
      }
    } else {
      if (!conns.length) {
        subBody = `<div class="empty-state">No Service Connector Hub Connectors found. Sync your tenancy from Settings → Accounts.</div>`;
      } else {
        subBody = `<div class="vcn-group-list" style="gap:11px;">${conns.map(cn => {
          const key = `conn::${cn.id}`;
          const isOpen = expandedOsItems.has(key);
          const curTab = osInnerTab[cn.id] || "details";
          const cTabBtn = (tId, label) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setOsInnerTab('${escapeAttr(cn.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span></button>`;
          const pHtml = curTab === "details"
            ? _osKvGrid([
                ["Connector Name", escapeHtml(cn.display_name)],
                ["OCID", formatOcidCopy(cn.id)],
                ["Source", `<span class="color-pill pill-vcn">${escapeHtml(cn.source_kind)}</span>`],
                ["Target", `<span class="color-pill pill-subnet">${escapeHtml(cn.target_kind)}</span>`],
                ["Tasks Count", String(cn.tasks_count ?? 0)],
                ["Description", escapeHtml(cn.description || "-")],
                ["Compartment", `<span class="color-pill pill-comp">${escapeHtml(cn.compartment_name)}</span>`],
                ["Region", escapeHtml(cn.region || "-")],
                ["Created", escapeHtml(formatUtc(cn.time_created))],
                ["Status", statePillHtml(cn.lifecycle_state)]
              ])
            : _osRenderTagsHtml(cn);
          return `
            <div class="vcn-group-card os-item-card ${isOpen ? "expanded" : ""}" data-os-item="${escapeAttr(key)}">
              <button type="button" class="vcn-group-header" onclick="toggleOsItem('${escapeAttr(key)}')">
                <div class="vcn-group-left">${chevronSvg()}${typeof ociMonDotHtml === "function" ? ociMonDotHtml(cn.id, cn.display_name, "Connector") : ""}<span class="vcn-group-title">${escapeHtml(cn.display_name)}</span><span class="color-pill pill-vcn">${escapeHtml(cn.source_kind)} → ${escapeHtml(cn.target_kind)}</span></div>
                <div class="vcn-group-right">${_osLocPills(cn)}<span class="color-pill pill-neutral">${escapeHtml(formatUtc(cn.time_created))}</span>${statePillHtml(cn.lifecycle_state)}</div>
              </button>
              <div class="vcn-group-body">
                <div class="inner-tabs" style="margin-bottom:12px;">${cTabBtn("details", "Details")}${cTabBtn("tags", "Tags")}</div>
                <div class="tab-panel-smooth">${pHtml}</div>
              </div>
            </div>`;
        }).join("")}</div>`;
      }
    }

    target.innerHTML = `<div class="${animClass}">${subTabsHtml}<div class="tab-panel-smooth">${subBody}</div></div>`;
  } else if (activeOsTab === "queue") {
    const qs = filterOs(oracleServicesData.queues);
    if (!qs.length) {
      target.innerHTML = `<div class="empty-state ${animClass}">No OCI Queues found. Sync your tenancy from Settings → Accounts.</div>`;
      return;
    }
    target.innerHTML = `<div class="${animClass} vcn-group-list" style="gap:11px;">${qs.map(qItem => {
      const key = `queue::${qItem.id}`;
      const isOpen = expandedOsItems.has(key);
      const curTab = osInnerTab[qItem.id] || "details";
      const cgs = qItem.consumer_groups || [];
      const chs = qItem.channels || [];
      const sq = qItem.stats_queue || {};
      const sdlq = qItem.stats_dlq || {};
      const qTabBtn = (tId, label, cnt = null) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setOsInnerTab('${escapeAttr(qItem.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span>${cnt !== null ? `<span class="tab-count">${cnt}</span>` : ""}</button>`;
      let pHtml = "";
      if (curTab === "details") {
        pHtml = _osKvGrid([
          ["Queue Name", escapeHtml(qItem.display_name)],
          ["OCID", formatOcidCopy(qItem.id)],
          ["Retention", `${qItem.retention_in_seconds ?? "-"} seconds`],
          ["Visibility Timeout", `${qItem.visibility_in_seconds ?? "-"} seconds`],
          ["Polling Timeout", `${qItem.timeout_in_seconds ?? "-"} seconds`],
          ["DLQ Max Delivery", String(qItem.dead_letter_queue_delivery_count ?? "-")],
          ["Channel Consumption Limit", `${qItem.channel_consumption_limit ?? "-"}%`],
          ["Messages Endpoint", `<span style="font-family:monospace;">${escapeHtml(qItem.messages_endpoint)}</span>`],
          ["Compartment", `<span class="color-pill pill-comp">${escapeHtml(qItem.compartment_name)}</span>`],
          ["Region", escapeHtml(qItem.region || "-")],
          ["Created", escapeHtml(formatUtc(qItem.time_created))],
          ["State", statePillHtml(qItem.lifecycle_state)]
        ]);
      } else if (curTab === "messages") {
        pHtml = _osKvGrid([
          ["Visible Messages", String(sq.visible_messages ?? qItem.visible_messages ?? 0)],
          ["In-Flight Messages", String(sq.in_flight_messages ?? qItem.in_flight_messages ?? 0)],
          ["Total Size (Bytes)", String(sq.size_in_bytes ?? 0)],
          ["Mode", `<span class="color-pill pill-neutral">Read-only stats (non-destructive)</span>`]
        ]);
      } else if (curTab === "dlq_messages") {
        pHtml = _osKvGrid([
          ["DLQ Visible Messages", String(sdlq.visible_messages ?? qItem.dlq_messages ?? 0)],
          ["DLQ In-Flight Messages", String(sdlq.in_flight_messages ?? 0)],
          ["DLQ Size (Bytes)", String(sdlq.size_in_bytes ?? 0)],
          ["Max Delivery Attempts", String(qItem.dead_letter_queue_delivery_count ?? "-")]
        ]);
      } else if (curTab === "channels") {
        pHtml = `
          <div class="vcn-group-list" style="gap:10px;">
            <div class="line-section">
              <div class="line-section-head"><span>Channels (${chs.length})</span></div>
              ${chs.length ? `<div class="table-wrap"><table><thead><tr><th>#</th><th>Channel ID</th></tr></thead><tbody>${chs.map((ch, idx) => `<tr><td>${idx + 1}</td><td><span class="color-pill pill-subnet">${escapeHtml(ch)}</span></td></tr>`).join("")}</tbody></table></div>` : `<div class="empty-state" style="padding:12px;">No active channels on this Queue.</div>`}
            </div>
            <div class="line-section">
              <div class="line-section-head"><span>Consumer Groups (${cgs.length})</span></div>
              ${cgs.length ? `<div class="table-wrap"><table><thead><tr><th>Consumer Group</th><th>OCID</th><th>Filter</th><th>DLQ Count</th><th>Created</th><th>State</th></tr></thead><tbody>${cgs.map(cg => `<tr><td>${escapeHtml(cg.display_name)}</td><td>${formatOcidCopy(cg.id)}</td><td>${escapeHtml(cg.filter || "-")}</td><td>${cg.dead_letter_queue_delivery_count ?? "-"}</td><td>${escapeHtml(formatUtc(cg.time_created))}</td><td>${statePillHtml(cg.lifecycle_state)}</td></tr>`).join("")}</tbody></table></div>` : `<div class="empty-state" style="padding:12px;">No Consumer Groups configured on this Queue.</div>`}
            </div>
          </div>`;
      } else if (curTab === "monitoring") {
        pHtml = _osKvGrid([
          ["Visible Messages", String(qItem.visible_messages ?? "-")],
          ["In-Flight Messages", String(qItem.in_flight_messages ?? "-")],
          ["Dead-Letter Queue (DLQ)", String(qItem.dlq_messages ?? "-")],
          ["Put Messages (1h)", String(qItem.put_messages ?? "-")],
          ["Get Messages (1h)", String(qItem.get_messages ?? "-")]
        ]);
      } else {
        pHtml = _osRenderTagsHtml(qItem);
      }
      return `
        <div class="vcn-group-card os-item-card ${isOpen ? "expanded" : ""}" data-os-item="${escapeAttr(key)}">
          <button type="button" class="vcn-group-header" onclick="toggleOsItem('${escapeAttr(key)}')">
            <div class="vcn-group-left">${chevronSvg()}${typeof ociMonDotHtml === "function" ? ociMonDotHtml(qItem.id, qItem.display_name, "Queue") : ""}<span class="vcn-group-title">${escapeHtml(qItem.display_name)}</span><span class="color-pill pill-rt">DLQ Max: ${qItem.dead_letter_queue_delivery_count ?? "-"}</span></div>
            <div class="vcn-group-right"><span class="color-pill pill-subnet">Visible: ${sq.visible_messages ?? qItem.visible_messages ?? 0}</span><span class="color-pill pill-nsg">Channels: ${chs.length}</span>${_osLocPills(qItem)}${statePillHtml(qItem.lifecycle_state)}</div>
          </button>
          <div class="vcn-group-body">
            <div class="inner-tabs" style="margin-bottom:12px;">${qTabBtn("details", "Details")}${qTabBtn("messages", "Messages", sq.visible_messages ?? 0)}${qTabBtn("dlq_messages", "Messages in DLQ", sdlq.visible_messages ?? 0)}${qTabBtn("channels", "Channels", chs.length + cgs.length)}${qTabBtn("monitoring", "Monitoring")}${qTabBtn("tags", "Tags")}</div>
            <div class="tab-panel-smooth">${pHtml}</div>
          </div>
        </div>`;
    }).join("")}</div>`;
  } else if (activeOsTab === "kubernetes") {
    const okeAll = (typeof ccData !== "undefined" && ccData.kubernetes_clusters) ? ccData.kubernetes_clusters : [];
    const okeItems = filterOs(okeAll);
    if (!okeItems.length) {
      target.innerHTML = `<div class="empty-state ${animClass}">No OCI Kubernetes (OKE) clusters found in your synced tenancy. Create an OKE cluster in OCI and click Sync Now.</div>`;
      return;
    }
    window.toggleOkeCluster = function(cid) {
      const isOpen = expandedOkeClusters.has(cid);
      if (isOpen) expandedOkeClusters.delete(cid);
      else expandedOkeClusters.add(cid);
      const card = Array.from(document.querySelectorAll(".oke-cluster-card")).find(el => el.getAttribute("data-oke-cluster") === cid);
      if (card) { card.classList.toggle("expanded", !isOpen); return; }
      renderOracleServicesBodyOnly(false);
    };
    window.toggleOkeNodePool = function(npKey) {
      const isOpen = expandedOkeNodePools.has(npKey);
      if (isOpen) expandedOkeNodePools.delete(npKey);
      else expandedOkeNodePools.add(npKey);
      const card = Array.from(document.querySelectorAll(".oke-np-card")).find(el => el.getAttribute("data-oke-np") === npKey);
      if (card) { card.classList.toggle("expanded", !isOpen); return; }
      renderOracleServicesBodyOnly(false);
    };
    window.toggleOkeVnp = function(vnpKey) {
      const isOpen = expandedOkeNodePools.has(vnpKey);
      if (isOpen) expandedOkeNodePools.delete(vnpKey);
      else expandedOkeNodePools.add(vnpKey);
      const card = Array.from(document.querySelectorAll(".oke-vnp-card")).find(el => el.getAttribute("data-oke-vnp") === vnpKey);
      if (card) { card.classList.toggle("expanded", !isOpen); return; }
      renderOracleServicesBodyOnly(false);
    };
    window.setOkeInnerTab = function(cid, tKey) {
      okeInnerTab[cid] = tKey;
      renderOracleServicesBodyOnly(false);
    };
    target.innerHTML = `<div class="${animClass} vcn-group-list" style="gap:11px;">${okeItems.map(renderOkeClusterCard).join("")}</div>`;
  }
}
