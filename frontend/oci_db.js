/* ============================================================================
 * OCI Databases Module (frontend/oci_db.js)
 * Matches N-Monitor OCI VCN/Instances card design (.vcn-group-card.inst-flat-card),
 * .inner-tabs, .fw-mini-meter, and smooth in-place expand/collapse & tab transitions.
 * Zero mock data.
 * ============================================================================ */

let ociDbData = {
  sync_info: { last_sync_at: null, next_sync_at: null, sync_interval_minutes: 60, is_syncing: false, last_error: "" },
  summary: { total_databases: 0, available_databases: 0, autonomous_dbs: 0, base_dbs: 0, mysql_dbs: 0, postgresql_dbs: 0, exadata_dbs: 0, nosql_dbs: 0, total_backups: 0 },
  databases: [],
  backups: []
};
let ociDbTopTab = "databases"; // "databases" | "autonomous" | "base" | "mysql" | "postgresql" | "backups"
let ociDbTenancyFilter = "ALL";
let ociDbRegionFilter = "ALL";
let ociDbCompartmentFilter = "ALL";
let ociDbVcnFilter = "ALL";
let ociDbSubnetFilter = "ALL";
let ociDbStateFilter = "ALL";
let ociDbSearchFilter = "";
let ociDbExpandedKeys = new Set();
let ociDbInspectorTabByKey = {}; // { [dbKey]: tabId }
let ociDbSyncing = false;

if (typeof document !== "undefined" && !document.getElementById("ociDbAnimStyle")) {
  const st = document.createElement("style");
  st.id = "ociDbAnimStyle";
  st.textContent = `
    @keyframes ociDbFadeSlide {
      from { opacity: 0; transform: translateY(4px); }
      to { opacity: 1; transform: translateY(0); }
    }
    .oci-db-panel-anim {
      animation: ociDbFadeSlide 0.2s cubic-bezier(0.22, 1, 0.36, 1);
    }
  `;
  document.head.appendChild(st);
}

const OCI_DB_TOP_TABS = [
  { id: "databases", label: "All Databases" },
  { id: "autonomous", label: "Autonomous DB" },
  { id: "base", label: "Base DB Service" },
  { id: "mysql", label: "MySQL HeatWave" },
  { id: "postgresql", label: "PostgreSQL" },
  { id: "exadata", label: "Exadata (ExaCS / ExaCC)" },
  { id: "nosql", label: "NoSQL Database" },
  { id: "backups", label: "Backups & Snapshots" }
];

const OCI_DB_INSPECTOR_TABS = [
  { id: "details", label: "Details" },
  { id: "connections", label: "Connections" },
  { id: "maintenance", label: "Maintenance" },
  { id: "endpoints", label: "Endpoints" },
  { id: "replicas", label: "Read replicas" },
  { id: "backups", label: "Backups" },
  { id: "channels", label: "Channels" },
  { id: "security", label: "Security" },
  { id: "monitoring", label: "Monitoring" },
  { id: "work_requests", label: "Work requests" },
  { id: "tags", label: "Tags" }
];

async function fetchOciDbData(reRender = true) {
  try {
    const res = await fetch(`${API_BASE}/databases/oci?_ts=${Date.now()}`, { cache: "no-store" });
    if (res.ok) {
      ociDbData = await res.json();
    }
  } catch (e) {
    // keep cached state
  } finally {
    if (reRender && typeof currentPage !== "undefined" && currentPage === "Databases") renderPage(false);
  }
}

async function syncOciDatabasesNow() {
  if (ociDbSyncing) return;
  ociDbSyncing = true;
  try {
    renderPage(false);
    const tObj = (typeof ociTenancies !== "undefined" ? ociTenancies : []).find(t => t.tenancy_name === ociDbTenancyFilter);
    const tid = (ociDbTenancyFilter !== "ALL" && tObj) ? tObj.id : "ALL";
    const reg = (tid !== "ALL" && ociDbRegionFilter) ? ociDbRegionFilter : "ALL";
    const res = await fetch(`${API_BASE}/databases/oci/sync?tenancy_id=${encodeURIComponent(tid)}&region=${encodeURIComponent(reg)}`, { method: "POST" });
    if (res.ok) {
      ociDbData = await res.json();
    }
  } catch (e) {
    // ignore
  } finally {
    ociDbSyncing = false;
    if (typeof currentPage !== "undefined" && (currentPage === "Databases" || currentPage === "Dashboard")) renderPage(false);
  }
}

function toggleOciDbExpand(key, safeDomId) {
  if (ociDbExpandedKeys.has(key)) {
    ociDbExpandedKeys.delete(key);
  } else {
    ociDbExpandedKeys.add(key);
  }
  const card = document.getElementById(`ociDbCard-${safeDomId}`);
  if (card) {
    card.classList.toggle("expanded", ociDbExpandedKeys.has(key));
  } else {
    renderPage(false);
  }
}

function expandAllOciDbs() {
  document.querySelectorAll("[data-oci-db-key]").forEach(el => {
    const k = el.getAttribute("data-oci-db-key");
    if (k) ociDbExpandedKeys.add(k);
    el.classList.add("expanded");
  });
}

function collapseAllOciDbs() {
  ociDbExpandedKeys.clear();
  document.querySelectorAll("[data-oci-db-key]").forEach(el => el.classList.remove("expanded"));
}

function setOciDbTopTab(tabId) {
  if (ociDbTopTab === tabId) return;
  ociDbTopTab = tabId;
  renderPage(false);
}

function selectOciDbInspectorTab(dbKey, tabId, safeDomId) {
  ociDbInspectorTabByKey[dbKey] = tabId;
  const dbObj = (ociDbData.databases || []).find(d => `${d.tenancy_id}:${d.region}:${d.id}` === dbKey);
  const tabBarEl = document.getElementById(`ociDbTabs-${safeDomId}`);
  const bodyEl = document.getElementById(`ociDbBody-${safeDomId}`);
  if (tabBarEl && bodyEl && dbObj) {
    tabBarEl.querySelectorAll(".inner-tab").forEach(btn => {
      btn.classList.toggle("active", btn.getAttribute("data-tab") === tabId);
    });
    bodyEl.classList.remove("oci-db-panel-anim");
    void bodyEl.offsetWidth;
    bodyEl.innerHTML = _renderOciDbTabContent(dbObj, tabId);
    bodyEl.classList.add("oci-db-panel-anim");
  } else {
    renderPage(false);
  }
}

function _ociDbStatePill(state) {
  const s = String(state || "UNKNOWN").toUpperCase();
  const ok = ["AVAILABLE", "ACTIVE", "RUNNING", "ATTACHED", "SUCCEEDED"].includes(s);
  const warn = ["PROVISIONING", "UPDATING", "BACKUP_IN_PROGRESS", "SCALE_IN_PROGRESS", "STARTING", "STOPPING", "IN_PROGRESS"].includes(s);
  return `<span class="status-pill ${ok ? "status-enabled" : (warn ? "status-warning" : "status-disabled")}">${escapeHtml(state || "-")}</span>`;
}

function _renderOciDbTabContent(d, tabId) {
  const dbBkps = (ociDbData.backups || []).filter(b => b.db_id === d.id);
  const kv = (lbl, val) => `<div class="line-kv-row"><span class="line-kv-label">${escapeHtml(lbl)}</span><span class="line-kv-val">${val}</span></div>`;

  if (tabId === "details") {
    const nodes = d.child_nodes || [];
    const pdbs = d.pluggable_databases || [];
    return `
      <div class="inst-detail-grid">
        <div class="line-section inst-card-place">
          <div class="line-section-head">
            <span style="color:var(--comp-accent);">General Information &amp; Placement</span>
            <span class="color-pill pill-comp">${escapeHtml(d.region || "-")}</span>
          </div>
          <div class="line-kv-list">
            ${kv("Display Name", escapeHtml(d.display_name || "-"))}
            ${kv("Lifecycle State", _ociDbStatePill(d.lifecycle_state))}
            ${kv("Service Family", escapeHtml(d.service_family || "-"))}
            ${kv("Compartment", `<span class="color-pill pill-comp">${escapeHtml(d.compartment_name || "-")}</span>`)}
            ${kv("Availability Domain", escapeHtml(d.availability_domain || d.region || "-"))}
            ${kv("Fault Domain", escapeHtml(d.fault_domain || "-"))}
            ${kv("Created Time", escapeHtml(typeof formatUtc === "function" ? formatUtc(d.time_created) : (d.time_created || "-")))}
          </div>
        </div>
        <div class="line-section inst-card-compute">
          <div class="line-section-head">
            <span style="color:var(--rt-accent);">Shape, Storage &amp; Configuration</span>
            <span class="color-pill pill-rt">${escapeHtml(d.engine || "-")} ${escapeHtml(d.engine_version || "")}</span>
          </div>
          <div class="line-kv-list">
            ${kv("Shape / Compute", escapeHtml(d.shape_name || `${d.compute_count ?? "-"} ${d.compute_model || ""}`))}
            ${kv("Data Storage", escapeHtml(d.storage_gb ? `${d.storage_gb} GB` : "-"))}
            ${kv("Storage Auto-Expand", d.storage_auto_scaling ? "Enabled" : "Disabled")}
            ${kv("Crash Recovery", escapeHtml(d.crash_recovery || "-"))}
            ${kv("Delete Protection", d.delete_protected ? "Enabled" : "Disabled")}
            ${kv("License Model", escapeHtml(d.license_model || "-"))}
            ${kv("High Availability", d.is_ha ? "Enabled" : "Standalone")}
          </div>
        </div>
      </div>
      ${nodes.length ? `
        <div class="line-section inst-card-net" style="margin-top:10px;">
          <div class="line-section-head"><span style="color:var(--vcn-accent);">DB Nodes / Instances</span><span class="color-pill pill-vcn">${nodes.length} Node(s)</span></div>
          <div style="display:flex;flex-wrap:wrap;gap:6px;">${nodes.map(nd => `<span class="color-pill pill-neutral">${escapeHtml(nd.hostname)} (${escapeHtml(nd.lifecycle_state)})</span>`).join("")}</div>
        </div>
      ` : ""}
      ${pdbs.length ? `
        <div class="line-section inst-card-net" style="margin-top:10px;">
          <div class="line-section-head"><span style="color:var(--vcn-accent);">Pluggable Databases</span><span class="color-pill pill-vcn">${pdbs.length} PDB(s)</span></div>
          <div style="display:flex;flex-wrap:wrap;gap:6px;">${pdbs.map(p => `<span class="color-pill pill-vcn">${escapeHtml(p.name)} (${escapeHtml(p.open_mode)})</span>`).join("")}</div>
        </div>
      ` : ""}
    `;
  }

  if (tabId === "connections") {
    const conns = d.connection_strings || {};
    return `
      <div class="line-section inst-card-net">
        <div class="line-section-head"><span style="color:var(--vcn-accent);">Connection Details</span><span class="color-pill pill-vcn">Port ${escapeHtml(String(d.port || "-"))}</span></div>
        <div class="line-kv-list">
          ${kv("Primary Endpoint / IP", `<span class="color-pill pill-neutral">${escapeHtml(d.endpoint || "-")}</span>`)}
          ${kv("Hostname Label", escapeHtml(d.hostname_label || "-"))}
          ${kv("Port", escapeHtml(String(d.port || "-")))}
          ${kv("VCN / Subnet", `<span class="color-pill pill-vcn">${escapeHtml(d.vcn_name || "-")}</span> <span class="color-pill pill-subnet">${escapeHtml(d.subnet_name || "-")}</span>`)}
          ${Object.entries(conns).map(([k, v]) => kv(k, `<code style="word-break:break-all;">${escapeHtml(String(v))}</code>`)).join("")}
        </div>
      </div>
    `;
  }

  if (tabId === "maintenance") {
    const dg = d.dataguard_details || null;
    return `
      <div class="line-section inst-card-compute">
        <div class="line-section-head"><span style="color:var(--rt-accent);">Maintenance &amp; Data Guard</span><span class="color-pill pill-rt">${escapeHtml(d.maintenance_display || "-")}</span></div>
        <div class="line-kv-list">
          ${kv("Maintenance Window / Schedule", escapeHtml(d.maintenance_display || "-"))}
          ${kv("Engine Version", escapeHtml(d.engine_version || "-"))}
          ${kv("Data Guard", d.data_guard_enabled ? "Enabled" : "Not Enabled")}
          ${dg ? kv("Data Guard Role / Mode", `${escapeHtml(dg.role || "-")} ${dg.protection_mode ? `· ${escapeHtml(dg.protection_mode)}` : ""}`) : ""}
          ${dg && dg.apply_lag ? kv("Apply Lag", escapeHtml(dg.apply_lag)) : ""}
        </div>
      </div>
    `;
  }

  if (tabId === "endpoints") {
    const eps = d.endpoints || [];
    return `
      <div class="line-section inst-card-net">
        <div class="line-section-head"><span style="color:var(--vcn-accent);">Database Endpoints</span><span class="color-pill pill-vcn">${eps.length || 1} Endpoint(s)</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Endpoint IP</th><th>Port</th><th>Modes</th><th>Resource Type</th><th>Status</th></tr></thead>
            <tbody>
              ${eps.length ? eps.map(ep => `
                <tr>
                  <td><span class="color-pill pill-neutral">${escapeHtml(ep.ip_address || "-")}</span></td>
                  <td>${escapeHtml(String(ep.port || d.port || "-"))}</td>
                  <td>${escapeHtml((ep.modes || []).join(", ") || "-")}</td>
                  <td>${escapeHtml(ep.resource_type || "-")}</td>
                  <td>${_ociDbStatePill(ep.status)}</td>
                </tr>
              `).join("") : `
                <tr>
                  <td><span class="color-pill pill-neutral">${escapeHtml(d.endpoint || "-")}</span></td>
                  <td>${escapeHtml(String(d.port || "-"))}</td>
                  <td>READ_WRITE</td>
                  <td>DBSYSTEM</td>
                  <td>${_ociDbStatePill(d.lifecycle_state)}</td>
                </tr>
              `}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  if (tabId === "replicas") {
    const reps = d.read_replicas || [];
    return `
      <div class="line-section inst-card-net">
        <div class="line-section-head"><span style="color:var(--vcn-accent);">Read Replicas</span><span class="color-pill pill-vcn">${reps.length} Replica(s)</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Replica Name</th><th>IP Address</th><th>Port</th><th>Shape</th><th>AD</th><th>Status</th></tr></thead>
            <tbody>
              ${reps.length ? reps.map(r => `
                <tr>
                  <td>${escapeHtml(r.display_name || "-")}</td>
                  <td><span class="color-pill pill-neutral">${escapeHtml(r.ip_address || "-")}</span></td>
                  <td>${escapeHtml(String(r.port || "-"))}</td>
                  <td>${escapeHtml(r.shape_name || "-")}</td>
                  <td>${escapeHtml(r.availability_domain || "-")}</td>
                  <td>${_ociDbStatePill(r.lifecycle_state)}</td>
                </tr>
              `).join("") : `<tr><td colspan="6" style="color:var(--text-muted);">No read replicas configured for this database.</td></tr>`}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  if (tabId === "backups") {
    const bp = d.backup_policy || {};
    return `
      <div class="line-stack">
        <div class="line-section inst-card-place">
          <div class="line-section-head"><span style="color:var(--comp-accent);">Backup Policy</span><span class="color-pill pill-comp">${bp.is_enabled ? "Enabled" : (dbBkps.length ? "Available" : "Disabled")}</span></div>
          <div class="line-kv-list">
            ${kv("Automatic Backups", bp.is_enabled ? "Enabled" : (d.backups_count > 0 ? "Available" : "Disabled"))}
            ${bp.retention_days ? kv("Retention Period", `${bp.retention_days} day(s)`) : ""}
            ${bp.window_start && bp.window_start !== "-" ? kv("Backup Window Start", escapeHtml(bp.window_start)) : ""}
          </div>
        </div>
        <div class="line-section inst-card-net">
          <div class="line-section-head"><span style="color:var(--vcn-accent);">Backups List</span><span class="color-pill pill-vcn">${dbBkps.length} Backup(s)</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Backup Name</th><th>Type</th><th>Status</th><th>Size</th><th>Started</th></tr></thead>
              <tbody>
                ${dbBkps.length ? dbBkps.map(b => `
                  <tr>
                    <td>${escapeHtml(b.display_name)}</td>
                    <td><span class="color-pill ${b.is_automatic ? "pill-subnet" : "pill-vcn"}">${escapeHtml(b.backup_type || "-")}</span></td>
                    <td>${_ociDbStatePill(b.lifecycle_state)}</td>
                    <td>${b.size_gb ? `${escapeHtml(String(b.size_gb))} GB` : "-"}</td>
                    <td>${escapeHtml(typeof formatUtc === "function" ? formatUtc(b.time_started) : (b.time_started || "-"))}</td>
                  </tr>
                `).join("") : `<tr><td colspan="5" style="color:var(--text-muted);">No backups recorded for this database yet.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    `;
  }

  if (tabId === "channels") {
    const chans = d.channels || [];
    return `
      <div class="line-section inst-card-net">
        <div class="line-section-head"><span style="color:var(--vcn-accent);">Replication Channels</span><span class="color-pill pill-vcn">${chans.length} Channel(s)</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Channel Name</th><th>Enabled</th><th>Status</th></tr></thead>
            <tbody>
              ${chans.length ? chans.map(c => `<tr><td>${escapeHtml(c.display_name)}</td><td>${c.is_enabled ? "Yes" : "No"}</td><td>${_ociDbStatePill(c.lifecycle_state)}</td></tr>`).join("") : `<tr><td colspan="3" style="color:var(--text-muted);">No replication channels configured for this database.</td></tr>`}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  if (tabId === "security") {
    return `
      <div class="line-section inst-card-agent">
        <div class="line-section-head"><span style="color:var(--nsg-accent);">Network Security, Encryption &amp; Access</span><span class="color-pill pill-nsg">${escapeHtml(d.encryption_key_type || "SYSTEM")}</span></div>
        <div class="line-kv-list">
          ${kv("VCN / Subnet", `<span class="color-pill pill-vcn">${escapeHtml(d.vcn_name || "-")}</span> <span class="color-pill pill-subnet">${escapeHtml(d.subnet_name || "-")}</span>`)}
          ${kv("Network Security Groups (NSGs)", (d.nsg_names || []).length ? d.nsg_names.map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") : "None")}
          ${kv("Encryption Key Type", escapeHtml(d.encryption_key_type || "SYSTEM"))}
          ${d.kms_key_id ? kv("KMS Key OCID", `<code>${escapeHtml(d.kms_key_id)}</code>`) : ""}
          ${kv("Certificate Type / mTLS", `${escapeHtml(d.certificate_type || "-")} (mTLS: ${d.mtls_required ? "Required" : "Optional"})`)}
          ${(d.whitelisted_ips || []).length ? kv("Allowed Client IPs", `<code>${escapeHtml(d.whitelisted_ips.join(", "))}</code>`) : ""}
        </div>
      </div>
    `;
  }

  if (tabId === "monitoring") {
    return `
      <div class="line-section inst-card-compute">
        <div class="line-section-head"><span style="color:var(--rt-accent);">Live OCI Monitoring Metrics</span><span class="color-pill pill-rt">Last 15m</span></div>
        <div class="line-kv-list">
          ${kv("CPU Utilization", d.cpu_percent !== null && d.cpu_percent !== undefined ? `<span class="color-pill pill-vcn">${d.cpu_percent}%</span>` : "N/A")}
          ${kv("Memory Utilization", d.memory_percent !== null && d.memory_percent !== undefined ? `<span class="color-pill pill-nsg">${d.memory_percent}%</span>` : "N/A")}
          ${kv("Storage Used / %", d.storage_percent !== null && d.storage_percent !== undefined ? `${d.storage_percent}` : "N/A")}
          ${kv("Active Connections / Sessions", d.active_sessions !== null && d.active_sessions !== undefined ? `<span class="color-pill pill-subnet">${d.active_sessions}</span>` : "N/A")}
          ${d.statements_rate !== null && d.statements_rate !== undefined ? kv("Statements Rate", String(d.statements_rate)) : ""}
        </div>
      </div>
    `;
  }

  if (tabId === "work_requests") {
    const wrs = d.work_requests || [];
    return `
      <div class="line-section inst-card-place">
        <div class="line-section-head"><span style="color:var(--comp-accent);">OCI Work Requests</span><span class="color-pill pill-comp">${wrs.length} Request(s)</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Operation</th><th>Status</th><th>Progress</th><th>Started</th><th>Finished</th></tr></thead>
            <tbody>
              ${wrs.length ? wrs.map(w => `
                <tr>
                  <td>${escapeHtml(w.operation_type || "-")}</td>
                  <td>${_ociDbStatePill(w.status)}</td>
                  <td>${w.percent_complete !== null && w.percent_complete !== undefined ? `${w.percent_complete}%` : "-"}</td>
                  <td>${escapeHtml(typeof formatUtc === "function" ? formatUtc(w.time_started) : (w.time_started || "-"))}</td>
                  <td>${escapeHtml(typeof formatUtc === "function" ? formatUtc(w.time_finished) : (w.time_finished || "-"))}</td>
                </tr>
              `).join("") : `<tr><td colspan="5" style="color:var(--text-muted);">No recent OCI Work Requests found for this database.</td></tr>`}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  // Tags
  const ff = d.freeform_tags || {};
  const df = d.defined_tags || {};
  const tagRows = [];
  Object.entries(df).forEach(([ns, kvs]) => {
    Object.entries(kvs || {}).forEach(([k, val]) => {
      tagRows.push(`<tr><td><span class="color-pill pill-vcn">Defined</span></td><td>${escapeHtml(ns)}</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(val))}</td></tr>`);
    });
  });
  Object.entries(ff).forEach(([k, val]) => {
    tagRows.push(`<tr><td><span class="color-pill pill-sec">Freeform</span></td><td>-</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(val))}</td></tr>`);
  });
  return `
    <div class="line-section inst-card-place">
      <div class="line-section-head"><span style="color:var(--comp-accent);">Tags (Defined &amp; Freeform)</span><span class="color-pill pill-comp">${tagRows.length} Tag(s)</span></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Tag Type</th><th>Namespace</th><th>Key</th><th>Value</th></tr></thead>
          <tbody>${tagRows.length ? tagRows.join("") : `<tr><td colspan="4" style="color:var(--text-muted);">No tags assigned to this database.</td></tr>`}</tbody>
        </table>
      </div>
    </div>
  `;
}

function renderOciDatabasesModule(container, stageClass) {
  const si = ociDbData.sync_info || {};
  const sum = ociDbData.summary || {};
  const dbsAll = ociDbData.databases || [];
  const bkpsAll = ociDbData.backups || [];

  const q = ociDbSearchFilter.trim().toLowerCase();
  const baseFilter = (item) => {
    if (ociDbTenancyFilter !== "ALL" && item.tenancy_name !== ociDbTenancyFilter) return false;
    if (ociDbRegionFilter !== "ALL" && item.region !== ociDbRegionFilter) return false;
    if (ociDbCompartmentFilter !== "ALL" && item.compartment_name !== ociDbCompartmentFilter) return false;
    if (ociDbVcnFilter !== "ALL" && item.vcn_name && item.vcn_name !== ociDbVcnFilter) return false;
    if (ociDbSubnetFilter !== "ALL" && item.subnet_name && item.subnet_name !== ociDbSubnetFilter) return false;
    if (ociDbStateFilter !== "ALL" && item.lifecycle_state !== ociDbStateFilter) return false;
    if (!q) return true;
    const blob = `${item.display_name || ""} ${item.db_name || ""} ${item.engine || ""} ${item.vcn_name || ""} ${item.subnet_name || ""} ${item.compartment_name || ""} ${item.endpoint || ""}`.toLowerCase();
    return blob.includes(q);
  };

  const tabFamilyFilter = {
    databases: () => true,
    autonomous: d => d.service_family === "Autonomous Database",
    base: d => d.service_family === "Base Database Service",
    mysql: d => d.service_family === "MySQL HeatWave",
    postgresql: d => d.service_family === "OCI PostgreSQL",
    exadata: d => d.service_family === "Exadata Cloud Service",
    nosql: d => d.service_family === "NoSQL Database"
  };

  const filteredDbs = dbsAll.filter(baseFilter).filter(tabFamilyFilter[ociDbTopTab] || (() => true));
  const filteredBkps = bkpsAll.filter(baseFilter);

  const countMap = {
    databases: dbsAll.length,
    autonomous: sum.autonomous_dbs ?? dbsAll.filter(tabFamilyFilter.autonomous).length,
    base: sum.base_dbs ?? dbsAll.filter(tabFamilyFilter.base).length,
    mysql: sum.mysql_dbs ?? dbsAll.filter(tabFamilyFilter.mysql).length,
    postgresql: sum.postgresql_dbs ?? dbsAll.filter(tabFamilyFilter.postgresql).length,
    exadata: sum.exadata_dbs ?? dbsAll.filter(tabFamilyFilter.exadata).length,
    nosql: sum.nosql_dbs ?? dbsAll.filter(tabFamilyFilter.nosql).length,
    backups: bkpsAll.length
  };

  const tenancies = Array.from(new Set([
    ...dbsAll.concat(bkpsAll).map(x => x.tenancy_name).filter(Boolean),
    ...((typeof ociTenancies !== "undefined" ? ociTenancies : []).map(t => t.tenancy_name).filter(Boolean))
  ])).sort();
  const regions = ociDbTenancyFilter === "ALL"
    ? []
    : Array.from(new Set([
        ...dbsAll.concat(bkpsAll).filter(x => x.tenancy_name === ociDbTenancyFilter).map(x => x.region).filter(Boolean),
        ...((typeof ociTenancies !== "undefined" ? ociTenancies : []).filter(t => t.tenancy_name === ociDbTenancyFilter).map(t => t.region).filter(Boolean))
      ])).sort();
  const compartments = Array.from(new Set(dbsAll.concat(bkpsAll).map(x => x.compartment_name).filter(Boolean))).sort();
  const states = Array.from(new Set(dbsAll.map(x => x.lifecycle_state).filter(Boolean))).sort();

  const dbCardsHtml = filteredDbs.length === 0
    ? `<div class="empty-state">No OCI databases found for the current filter. Click Sync Now to fetch from Oracle Cloud.</div>`
    : filteredDbs.map((d, idx) => {
        const key = `${d.tenancy_id}:${d.region}:${d.id}`;
        const safeDomId = `db_${idx}`;
        const isExp = ociDbExpandedKeys.has(key);
        const activeTab = ociDbInspectorTabByKey[key] || "details";

        const hasCpu = d.cpu_percent !== null && d.cpu_percent !== undefined;
        const hasMem = d.memory_percent !== null && d.memory_percent !== undefined;
        const cpuPct = hasCpu ? Math.max(0, Math.min(100, Number(d.cpu_percent) || 0)) : 0;
        const memPct = hasMem ? Math.max(0, Math.min(100, Number(d.memory_percent) || 0)) : 0;
        const cpuColor = !hasCpu ? "#94a3b8" : (cpuPct >= 85 ? "#dc2626" : (cpuPct >= 65 ? "#d97706" : "#0ea5e9"));
        const memColor = !hasMem ? "#94a3b8" : (memPct >= 85 ? "#dc2626" : (memPct >= 65 ? "#d97706" : "#8b5cf6"));

        return `
          <div class="vcn-group-card inst-flat-card ${isExp ? "expanded" : ""}" id="ociDbCard-${safeDomId}" data-oci-db-key="${escapeAttr(key)}">
            <button type="button" class="vcn-group-header" onclick="toggleOciDbExpand('${escapeAttr(key)}','${safeDomId}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                ${typeof ociMonDotHtml === "function" ? ociMonDotHtml(d.id, d.display_name, "Database") : ""}
                <span class="icon-badge icon-vcn">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>
                </span>
                <span class="vcn-group-title">${escapeHtml(d.display_name)}</span>
                <span class="color-pill pill-rt">${escapeHtml(d.engine)} ${escapeHtml(d.engine_version || "")}</span>
                <span class="color-pill pill-neutral">${escapeHtml(d.size_display || "-")}</span>
              </div>
              <div class="inst-center-metrics">
                <div class="fw-mini-meter">
                  <div class="fw-mini-meter-top"><span>CPU</span><span>${hasCpu ? `${cpuPct}%` : "-"}</span></div>
                  <div class="fw-mini-track"><div class="fw-mini-fill" style="width:${hasCpu ? Math.max(4, cpuPct) : 0}%;background:${cpuColor};"></div></div>
                </div>
                <div class="fw-mini-meter">
                  <div class="fw-mini-meter-top"><span>Memory</span><span>${hasMem ? `${memPct}%` : "-"}</span></div>
                  <div class="fw-mini-track"><div class="fw-mini-fill" style="width:${hasMem ? Math.max(4, memPct) : 0}%;background:${memColor};"></div></div>
                </div>
              </div>
              <div class="vcn-group-right">
                <span class="color-pill pill-comp">Compartment: ${escapeHtml(d.compartment_name || "-")}</span>
                <span class="color-pill pill-vcn">VCN: ${escapeHtml(d.vcn_name || "-")}</span>
                <span class="color-pill pill-subnet">Subnet: ${escapeHtml(d.subnet_name || "-")}</span>
                <span class="color-pill pill-neutral">IP: ${escapeHtml(d.endpoint || "-")}</span>
                <span class="color-pill pill-neutral">${escapeHtml(d.region || "-")}</span>
                ${_ociDbStatePill(d.lifecycle_state)}
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="inner-tabs" id="ociDbTabs-${safeDomId}">
                ${OCI_DB_INSPECTOR_TABS.map(t => `
                  <button type="button" class="inner-tab ${activeTab === t.id ? "active" : ""}" data-tab="${t.id}"
                          onclick="event.stopPropagation();selectOciDbInspectorTab('${escapeAttr(key)}','${t.id}','${safeDomId}')">
                    ${escapeHtml(t.label)}
                  </button>
                `).join("")}
              </div>
              <div id="ociDbBody-${safeDomId}" class="oci-db-panel-anim">
                ${_renderOciDbTabContent(d, activeTab)}
              </div>
            </div>
          </div>
        `;
      }).join("");

  const bkpRowsHtml = filteredBkps.length === 0
    ? `<div class="empty-state">No OCI database backups found for the current filter.</div>`
    : `
      <div class="table-wrap">
        <table>
          <thead><tr><th>Backup Name</th><th>Database</th><th>Engine</th><th>Type</th><th>Status</th><th>Size</th><th>Region</th><th>Started</th></tr></thead>
          <tbody>
            ${filteredBkps.map(b => `
              <tr>
                <td>${escapeHtml(b.display_name)}</td>
                <td>${escapeHtml(b.db_name || "-")}</td>
                <td><span class="color-pill pill-nsg">${escapeHtml(b.engine || "-")}</span></td>
                <td><span class="color-pill ${b.is_automatic ? "pill-subnet" : "pill-vcn"}">${escapeHtml(b.backup_type || "-")}</span></td>
                <td>${_ociDbStatePill(b.lifecycle_state)}</td>
                <td>${b.size_gb ? `${escapeHtml(String(b.size_gb))} GB` : "-"}</td>
                <td>${escapeHtml(b.region || "-")}</td>
                <td>${escapeHtml(typeof formatUtc === "function" ? formatUtc(b.time_started) : (b.time_started || "-"))}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;

  const tenancyOpts = [{ value: "ALL", label: "All Tenancies", color: "#64748b" }, ...tenancies.map(t => ({ value: t, label: t, color: "#c74634" }))];
  const regionOpts = [{ value: "ALL", label: "All Regions", color: "#64748b" }, ...regions.map(r => ({ value: r, label: r, color: "#0ea5e9" }))];
  const compOpts = [{ value: "ALL", label: "All Compartments", color: "var(--comp-accent)" }, ...compartments.map(c => ({ value: c, label: c, color: "var(--comp-accent)" }))];
  const dbVcns = Array.from(new Set([
    ...dbsAll.map(d => d.vcn_name).filter(v => v && v !== "-"),
    ...((typeof networkData !== "undefined" ? (networkData.vcns || []) : [])
      .filter(v => (ociDbTenancyFilter === "ALL" || v.tenancy_name === ociDbTenancyFilter) &&
                   (ociDbRegionFilter === "ALL" || v.region === ociDbRegionFilter) &&
                   (ociDbCompartmentFilter === "ALL" || v.compartment_name === ociDbCompartmentFilter))
      .map(v => v.display_name).filter(Boolean))
  ])).sort();
  const dbVcnOpts = [{ value: "ALL", label: "All VCNs", color: "var(--vcn-accent)" }, ...dbVcns.map(v => ({ value: v, label: v, color: "var(--vcn-accent)" }))];
  const dbSubnets = Array.from(new Set([
    ...dbsAll.filter(d => ociDbVcnFilter === "ALL" || d.vcn_name === ociDbVcnFilter).map(d => d.subnet_name).filter(s => s && s !== "-"),
    ...((typeof networkData !== "undefined" ? (networkData.subnets || []) : [])
      .filter(s => (ociDbTenancyFilter === "ALL" || s.tenancy_name === ociDbTenancyFilter) &&
                   (ociDbRegionFilter === "ALL" || s.region === ociDbRegionFilter) &&
                   (ociDbCompartmentFilter === "ALL" || s.compartment_name === ociDbCompartmentFilter) &&
                   (ociDbVcnFilter === "ALL" || s.vcn_name === ociDbVcnFilter))
      .map(s => s.display_name).filter(Boolean))
  ])).sort();
  const dbSubnetOpts = [{ value: "ALL", label: "All Subnets", color: "var(--subnet-accent)" }, ...dbSubnets.map(s => ({ value: s, label: s, color: "var(--subnet-accent)" }))];
  const stateOpts = [{ value: "ALL", label: "All States", color: "#16a34a" }, ...states.map(s => ({ value: s, label: s, color: ["ACTIVE", "AVAILABLE"].includes(s) ? "#16a34a" : "#64748b" }))];

  container.innerHTML = `
    <div class="${stageClass}" style="display:flex;flex-direction:column;flex:1;">
      <div class="sync-bar">
        <div class="sync-meta">
          <span class="sync-chip"><span class="dot-indicator" style="background-color:#10b981;"></span>Last Sync: ${escapeHtml(typeof formatUtc === "function" ? formatUtc(si.last_sync_at) : (si.last_sync_at || "Never"))}</span>
        </div>
        <div class="sync-controls">
          ${typeof buildGraphicDropdown === "function" ? buildGraphicDropdown("ociDbTenancy", "oci_db_tenancy", ociDbTenancyFilter, tenancyOpts, "#c74634") : ""}
          ${ociDbTenancyFilter !== "ALL" && typeof buildGraphicDropdown === "function" ? buildGraphicDropdown("ociDbRegion", "oci_db_region", ociDbRegionFilter, regionOpts, "#0ea5e9") : ""}
          <input type="text" class="filter-input" placeholder="Search DB, engine, VCN, IP..." value="${escapeAttr(ociDbSearchFilter)}" oninput="ociDbSearchFilter=this.value;renderPage(false);" />
          <button type="button" class="btn-primary" onclick="syncOciDatabasesNow()" ${ociDbSyncing ? "disabled" : ""}>
            ${ociDbSyncing ? "Syncing Databases..." : "Sync Databases"}
          </button>
        </div>
      </div>

      <div class="net-tabs">
        ${OCI_DB_TOP_TABS.map(tab => `
          <button type="button" class="net-tab ${ociDbTopTab === tab.id ? "active" : ""}" data-tab="${tab.id}" onclick="setOciDbTopTab('${tab.id}')">
            ${typeof tabIconSvg==="function"?tabIconSvg(tab.id):""}<span>${escapeHtml(tab.label)}</span>
            <span class="tab-count">${countMap[tab.id] || 0}</span>
          </button>
        `).join("")}
      </div>

      <div class="tab-toolbar">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          ${compartments.length > 0 && typeof buildGraphicDropdown === "function" ? buildGraphicDropdown("ociDbComp", "oci_db_comp", ociDbCompartmentFilter, compOpts, "var(--comp-accent)") : ""}
          ${typeof buildGraphicDropdown === "function" ? buildGraphicDropdown("ociDbVcn", "oci_db_vcn", ociDbVcnFilter, dbVcnOpts, "var(--vcn-accent)") : ""}
          ${typeof buildGraphicDropdown === "function" ? buildGraphicDropdown("ociDbSubnet", "oci_db_subnet", ociDbSubnetFilter, dbSubnetOpts, "var(--subnet-accent)") : ""}
          ${states.length > 0 && typeof buildGraphicDropdown === "function" ? buildGraphicDropdown("ociDbState", "oci_db_state", ociDbStateFilter, stateOpts, "#16a34a") : ""}
        </div>
        ${ociDbTopTab !== "backups" ? `
          <div style="display:flex;align-items:center;gap:6px;">
            <button type="button" class="btn-secondary" onclick="expandAllOciDbs()">Expand All</button>
            <button type="button" class="btn-secondary" onclick="collapseAllOciDbs()">Collapse All</button>
          </div>
        ` : ""}
      </div>

      <div class="oci-db-panel-anim" style="display:flex;flex-direction:column;gap:8px;flex:1;">
        ${ociDbTopTab === "backups" ? bkpRowsHtml : dbCardsHtml}
      </div>
    </div>
  `;
}
