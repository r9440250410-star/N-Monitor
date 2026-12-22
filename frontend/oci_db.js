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
let ociDbCategoryGroup = "all"; // "all" | "oracle_ai" | "databases_grp" | "nosql" | "backups"
let ociDbTopTab = "databases"; // active sub-tab or top-tab id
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

const OCI_DB_PRIMARY_GROUPS = [
  { id: "all", label: "All Databases" },
  { id: "oracle_ai", label: "Oracle AI Database" },
  { id: "databases_grp", label: "Database's" },
  { id: "backups", label: "Backups & Snapshots" }
];

const OCI_DB_SUB_TABS = {
  oracle_ai: [
    { id: "autonomous", label: "Autonomous AI Database" },
    { id: "base", label: "Oracle Base Database Service" },
    { id: "exadata", label: "Oracle Exadata Database Service on Dedicated Infrastructure" },
    { id: "multicloud", label: "Database Multicloud Integrations" }
  ],
  databases_grp: [
    { id: "mysql", label: "MySQL Heatwave" },
    { id: "postgresql", label: "PostgreSQL" },
    { id: "mysql_aws", label: "MySQL Heatwave AWS" },
    { id: "nosql", label: "Oracle NoSQL Database" }
  ]
};

window.setOciDbCategoryGroup = function(grpId) {
  ociDbCategoryGroup = grpId || "all";
  if (grpId === "all") {
    ociDbTopTab = "databases";
  } else if (grpId === "oracle_ai") {
    const valid = OCI_DB_SUB_TABS.oracle_ai.map(t => t.id);
    if (!valid.includes(ociDbTopTab)) ociDbTopTab = "autonomous";
  } else if (grpId === "databases_grp") {
    const valid = OCI_DB_SUB_TABS.databases_grp.map(t => t.id);
    if (!valid.includes(ociDbTopTab)) ociDbTopTab = "mysql";
  } else {
    ociDbTopTab = grpId;
  }
  if (typeof renderPage === "function") renderPage(false);
};

const OCI_DB_INSPECTOR_TABS = [
  { id: "details", label: "Details" },
  { id: "connections", label: "Connections" },
  { id: "maintenance", label: "Maintenance" },
  { id: "endpoints", label: "Endpoints" },
  { id: "replicas", label: "Read replicas" },
  { id: "backups", label: "Backups" },
  { id: "channels", label: "Channels" },
  { id: "monitoring", label: "Monitoring" },
  { id: "work_requests", label: "Work requests" },
  { id: "tags", label: "Tags" }
];

const OCI_BASE_INSPECTOR_TABS = [
  { id: "details", label: "DB system information" },
  { id: "base_dbs", label: "Databases" },
  { id: "base_nodes", label: "Nodes" },
  { id: "base_console", label: "Console connections" },
  { id: "base_updates_os", label: "Updates (OS)" },
  { id: "base_updates_gi", label: "Updates (GI)" },
  { id: "monitoring", label: "Monitoring" },
  { id: "work_requests", label: "Work requests" },
  { id: "tags", label: "Tags" }
];

const OCI_PG_INSPECTOR_TABS = [
  { id: "details", label: "Details" },
  { id: "pg_management", label: "Management policy & autoscaling" },
  { id: "pg_nodes", label: "Database system nodes" },
  { id: "backups", label: "Backups" },
  { id: "monitoring", label: "Monitoring" },
  { id: "tags", label: "Tags" }
];

const OCI_ADB_INSPECTOR_TABS = [
  { id: "details", label: "Autonomous AI Database information" },
  { id: "adb_tools", label: "Tool configuration" },
  { id: "backups", label: "Backups" },
  { id: "adb_keys", label: "Key history" },
  { id: "adb_dr", label: "Disaster recovery" },
  { id: "adb_clones", label: "Refreshable clones" },
  { id: "monitoring", label: "Monitoring" },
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
  const fmtDt = (dt) => escapeHtml(typeof formatUtc === "function" ? formatUtc(dt) : (dt || "-"));

  if (d.service_family === "OCI PostgreSQL") {
    const pg = d.pg_details || {};
    const mp = pg.management_policy || {};
    const nodes = d.child_nodes || [];
    const pm = d.pg_metrics || {};

    if (tabId === "details") {
      const ocidShort = d.id ? `...${String(d.id).slice(-12)}` : "-";
      const cfgShort = pg.config_id && pg.config_id !== "-" ? `...${String(pg.config_id).slice(-16)}` : "-";
      return `
        <div class="inst-detail-grid">
          <div class="line-section inst-card-place">
            <div class="line-section-head">
              <span style="color:var(--comp-accent);">General Information</span>
              <span class="color-pill pill-comp">${escapeHtml(d.region || "-")}</span>
            </div>
            <div class="line-kv-list">
              ${kv("OCID", `<code title="${escapeAttr(d.id || "")}">${escapeHtml(ocidShort)}</code>`)}
              ${kv("Compartment", `<span class="color-pill pill-comp">${escapeHtml(d.compartment_name || "-")}</span>`)}
              ${kv("Created", fmtDt(d.time_created))}
              ${kv("PostgreSQL version", escapeHtml(d.engine_version || "-"))}
              ${kv("Performance tier", escapeHtml(pg.performance_tier || "-"))}
              ${kv("Database system type", escapeHtml(pg.system_type || "-"))}
              ${kv("Availability Domain", escapeHtml(d.availability_domain || "-"))}
              ${kv("Database system role", escapeHtml(pg.role || "-"))}
              ${kv("Encryption key", escapeHtml(pg.encryption_key || "Oracle-managed keys"))}
              ${kv("Last updated", fmtDt(pg.time_updated))}
            </div>
          </div>
          <div class="line-stack" style="gap:10px;">
            <div class="line-section inst-card-compute">
              <div class="line-section-head">
                <span style="color:var(--rt-accent);">Hardware Configuration</span>
                <span class="color-pill pill-rt">${escapeHtml(d.shape_name || "-")}</span>
              </div>
              <div class="line-kv-list">
                ${kv("Shape", escapeHtml(d.shape_name || "-"))}
                ${kv("OCPU count", escapeHtml(String(d.compute_count ?? "-")))}
                ${kv("Memory (GB)", escapeHtml(String(d.memory_gb ?? "-")))}
                ${kv("Configuration", `<code title="${escapeAttr(pg.config_id || "")}">${escapeHtml(cfgShort)}</code>`)}
              </div>
            </div>
            <div class="line-section inst-card-net">
              <div class="line-section-head">
                <span style="color:var(--vcn-accent);">Network Configuration</span>
              </div>
              <div class="line-kv-list">
                ${kv("Subnet", `<span class="color-pill pill-subnet">${escapeHtml(d.subnet_name || "-")}</span>`)}
                ${kv("Virtual Cloud Network", `<span class="color-pill pill-vcn">${escapeHtml(d.vcn_name || "-")}</span>`)}
                ${kv("Reader endpoint", pg.reader_endpoint_enabled ? "Enabled" : "Disabled")}
                ${kv("NSGs", (d.nsg_names || []).length ? d.nsg_names.map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") : "-")}
              </div>
            </div>
            <div class="line-section inst-card-net">
              <div class="line-section-head">
                <span style="color:var(--vcn-accent);">Connection Details</span>
                <span class="color-pill pill-vcn">Port ${escapeHtml(String(d.port || 5432))}</span>
              </div>
              <div class="line-kv-list">
                ${kv("Primary endpoint", `<span class="color-pill pill-neutral">${escapeHtml(d.endpoint || "-")}</span>`)}
                ${kv("Primary endpoint FQDN", pg.primary_fqdn && pg.primary_fqdn !== "-" ? `<code style="word-break:break-all;">${escapeHtml(pg.primary_fqdn)}</code>` : "-")}
                ${kv("Reader endpoint FQDN", pg.reader_fqdn && pg.reader_fqdn !== "-" ? `<code style="word-break:break-all;">${escapeHtml(pg.reader_fqdn)}</code>` : "-")}
              </div>
            </div>
          </div>
        </div>`;
    }

    if (tabId === "pg_management") {
      const asPols = mp.autoscaling_policies || [];
      return `
        <div class="line-stack" style="gap:10px;">
          <div class="inst-detail-grid">
            <div class="line-stack" style="gap:10px;">
              <div class="line-section inst-card-place">
                <div class="line-section-head"><span style="color:var(--comp-accent);">Automatic Backups</span></div>
                <div class="line-kv-list">
                  ${kv("Automatic backups", escapeHtml(mp.automatic_backups || "Disabled"))}
                  ${kv("Backup frequency", escapeHtml(mp.backup_frequency || "None"))}
                  ${kv("Backup retention period (days)", escapeHtml(String(mp.backup_retention_days ?? 0)))}
                </div>
              </div>
              <div class="line-section inst-card-place">
                <div class="line-section-head"><span style="color:var(--comp-accent);">Backup Copy</span></div>
                <div class="line-kv-list">
                  ${kv("Backup copy", escapeHtml(mp.backup_copy || "Disabled"))}
                  ${kv("Encryption key", escapeHtml(mp.backup_copy_kms || "-"))}
                </div>
              </div>
            </div>
            <div class="line-stack" style="gap:10px;">
              <div class="line-section inst-card-compute">
                <div class="line-section-head"><span style="color:var(--rt-accent);">Point-in-time Recovery &amp; RPO</span></div>
                <div class="line-kv-list">
                  ${kv("Point-in-time recovery", escapeHtml(mp.pitr || "Disabled"))}
                  ${kv("Is RPO enforced", escapeHtml(mp.rpo_enforced || "Disabled"))}
                  ${kv("RPO in seconds", escapeHtml(String(mp.rpo_seconds ?? 300)))}
                </div>
              </div>
              <div class="line-section inst-card-compute">
                <div class="line-section-head"><span style="color:var(--rt-accent);">Maintenance</span></div>
                <div class="line-kv-list">
                  ${kv("Day of the week", escapeHtml(mp.maintenance_day || "-"))}
                  ${kv("Maintenance window", escapeHtml(mp.maintenance_window || "-"))}
                </div>
              </div>
            </div>
          </div>
          <div class="line-section inst-card-net">
            <div class="line-section-head"><span style="color:var(--vcn-accent);">Autoscaling Policies</span><span class="color-pill pill-vcn">${asPols.length} Policy</span></div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Name</th><th>Status</th><th>Policy Type</th></tr></thead>
                <tbody>
                  ${asPols.length ? asPols.map(a => `<tr><td>${escapeHtml(a.name)}</td><td>${_ociDbStatePill(a.status)}</td><td>${escapeHtml(a.policy_type)}</td></tr>`).join("") : `<tr><td colspan="3" style="color:var(--text-muted);">No policies configured.</td></tr>`}
                </tbody>
              </table>
            </div>
          </div>
        </div>`;
    }

    if (tabId === "pg_nodes") {
      return `
        <div class="line-section inst-card-net">
          <div class="line-section-head"><span style="color:var(--vcn-accent);">Database System Nodes</span><span class="color-pill pill-vcn">${nodes.length} Node(s)</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Node ID</th><th>Status</th><th>Type</th><th>Availability Domain</th><th>Created</th><th>Private IP Address</th><th>FQDN</th></tr></thead>
              <tbody>
                ${nodes.length ? nodes.map(nd => `
                  <tr>
                    <td>${escapeHtml(nd.hostname || "-")}</td>
                    <td><code>${escapeHtml(nd.id || "-")}</code></td>
                    <td>${_ociDbStatePill(nd.lifecycle_state)}</td>
                    <td>${escapeHtml(nd.type || "Primary")}</td>
                    <td>${escapeHtml(nd.availability_domain || "-")}</td>
                    <td>${fmtDt(nd.time_created)}</td>
                    <td><span class="color-pill pill-neutral">${escapeHtml(nd.private_ip || "-")}</span></td>
                    <td><code style="word-break:break-all;">${escapeHtml(nd.fqdn || "-")}</code></td>
                  </tr>
                `).join("") : `<tr><td colspan="8" style="color:var(--text-muted);">No database system nodes found.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>`;
    }

    if (tabId === "backups") {
      return `
        <div class="line-section inst-card-net">
          <div class="line-section-head"><span style="color:var(--vcn-accent);">Backups</span><span class="color-pill pill-vcn">${dbBkps.length} Backup(s)</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>State</th><th>Creation Type</th><th>Size</th><th>Created</th></tr></thead>
              <tbody>
                ${dbBkps.length ? dbBkps.map(b => `
                  <tr>
                    <td>${escapeHtml(b.display_name)}</td>
                    <td>${_ociDbStatePill(b.lifecycle_state)}</td>
                    <td><span class="color-pill ${b.is_automatic ? "pill-subnet" : "pill-vcn"}">${escapeHtml(b.backup_type || "-")}</span></td>
                    <td>${b.size_gb ? `${escapeHtml(String(b.size_gb))} GB` : "-"}</td>
                    <td>${fmtDt(b.time_started)}</td>
                  </tr>
                `).join("") : `<tr><td colspan="5" style="color:var(--text-muted);">No items to display.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>`;
    }

    if (tabId === "monitoring") {
      if (typeof renderOciMetricsTabHtml === "function") {
        return renderOciMetricsTabHtml("postgresql", d.id, "oci_postgresql");
      }
      return `<div class="empty-state" style="padding:18px;">Monitoring chart engine not loaded.</div>`;
    }
  }

  if (d.service_family === "MySQL HeatWave") {
    const md = d.mysql_details || {};
    const mm = md.maintenance || {};
    const bp = md.backup_plan || {};
    const ocidShort = d.id ? `...${String(d.id).slice(-16)}` : "-";

    if (tabId === "details") {
      return `
        <div class="line-stack" style="gap:10px;">
          <div class="inst-detail-grid">
            <div class="line-stack" style="gap:10px;">
              <div class="line-section inst-card-place">
                <div class="line-section-head">
                  <span style="color:var(--comp-accent);">DB System Information</span>
                  <span class="color-pill pill-comp">${escapeHtml(d.region || "-")}</span>
                </div>
                <div class="line-kv-list">
                  ${kv("Name", escapeHtml(d.display_name || "-"))}
                  ${kv("OCID", `<code title="${escapeAttr(d.id || "")}">${escapeHtml(ocidShort)}</code>`)}
                  ${kv("Description", escapeHtml(d.description || "-"))}
                  ${kv("Compartment", `<span class="color-pill pill-comp">${escapeHtml(d.compartment_name || "-")}</span>`)}
                  ${kv("Created", fmtDt(d.time_created))}
                  ${kv("Last updated", fmtDt(md.time_updated))}
                  ${kv("Database version", escapeHtml(d.engine_version || "-"))}
                  ${kv("Access mode", escapeHtml(md.access_mode || "All users"))}
                  ${kv("Database mode", escapeHtml(md.database_mode || "Read/write"))}
                  ${kv("Crash recovery", escapeHtml(d.crash_recovery || "-"))}
                </div>
              </div>
              <div class="line-section inst-card-compute">
                <div class="line-section-head">
                  <span style="color:var(--rt-accent);">Resource Allocation &amp; Encrypt</span>
                  <span class="color-pill pill-rt">${escapeHtml(d.shape_name || "-")}</span>
                </div>
                <div class="line-kv-list">
                  ${kv("Shape", escapeHtml(d.shape_name || "-"))}
                  ${kv("Storage size", escapeHtml(d.storage_gb ? `${d.storage_gb} GiB` : "-"))}
                  ${kv("Automatic storage expansion", d.storage_auto_scaling ? "Enabled" : "Disabled")}
                  ${kv("Configuration", `<code title="${escapeAttr(md.configuration_id || "")}">${escapeHtml(md.configuration_id && md.configuration_id !== "-" ? `...${String(md.configuration_id).slice(-14)}` : "-")}</code>`)}
                  ${kv("Encryption key", d.encryption_key_type === "BYOK" && d.kms_key_id ? `<code>${escapeHtml(d.kms_key_id)}</code>` : "Oracle-managed key")}
                </div>
              </div>
            </div>
            <div class="line-stack" style="gap:10px;">
              <div class="line-section inst-card-net">
                <div class="line-section-head"><span style="color:var(--vcn-accent);">HeatWave Cluster &amp; High Availability</span></div>
                <div class="line-kv-list">
                  ${kv("HeatWave cluster", md.is_heatwave_attached ? `Enabled (${d.compute_count || "-"} nodes)` : "Disabled")}
                  ${kv("High availability", md.is_ha ? "Enabled" : "Disabled")}
                </div>
              </div>
              <div class="line-section inst-card-agent">
                <div class="line-section-head"><span style="color:var(--nsg-accent);">Delete Protection</span></div>
                <div class="line-kv-list">
                  ${kv("Delete protected", d.delete_protected ? "Enabled" : "Disabled")}
                </div>
              </div>
            </div>
          </div>
        </div>`;
    }

    if (tabId === "connections") {
      return `
        <div class="inst-detail-grid">
          <div class="line-stack" style="gap:10px;">
            <div class="line-section inst-card-net">
              <div class="line-section-head"><span style="color:var(--vcn-accent);">Networking</span></div>
              <div class="line-kv-list">
                ${kv("Virtual cloud network", `<span class="color-pill pill-vcn">${escapeHtml(d.vcn_name || "-")}</span>`)}
                ${kv("Subnet", `<span class="color-pill pill-subnet">${escapeHtml(d.subnet_name || "-")}</span>`)}
                ${kv("Availability domain", escapeHtml(d.availability_domain || "-"))}
                ${kv("Fault domain", escapeHtml(d.fault_domain || "-"))}
                ${kv("Network security groups", (d.nsg_names || []).length ? d.nsg_names.map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") : "-")}
              </div>
            </div>
            <div class="line-section inst-card-agent">
              <div class="line-section-head"><span style="color:var(--nsg-accent);">Security Certificate &amp; REST</span></div>
              <div class="line-kv-list">
                ${kv("Security certificate", escapeHtml(d.certificate_type || "Service defined"))}
                ${kv("REST configuration", escapeHtml(md.rest_status || "Disabled"))}
              </div>
            </div>
          </div>
          <div class="line-stack" style="gap:10px;">
            <div class="line-section inst-card-net">
              <div class="line-section-head"><span style="color:var(--vcn-accent);">Primary Endpoint &amp; Read Endpoint</span></div>
              <div class="line-kv-list">
                ${kv("Private IP address", `<span class="color-pill pill-neutral">${escapeHtml(d.endpoint || "-")}</span>`)}
                ${kv("Internal FQDN", escapeHtml(d.hostname_label && d.hostname_label !== "-" ? d.hostname_label : "-"))}
                ${kv("Database port", escapeHtml(String(d.port || 3306)))}
                ${kv("Database X protocol port", escapeHtml(String(md.port_x || 33060)))}
                ${kv("Read endpoint", md.read_endpoint_enabled ? "Enabled" : "Disabled")}
              </div>
            </div>
          </div>
        </div>`;
    }

    if (tabId === "maintenance") {
      return `
        <div class="inst-detail-grid">
          <div class="line-section inst-card-compute">
            <div class="line-section-head"><span style="color:var(--rt-accent);">Maintenance Configuration</span></div>
            <div class="line-kv-list">
              ${kv("Maintenance window start", escapeHtml(mm.window_start || d.maintenance_display || "-"))}
              ${kv("Schedule type", escapeHtml(mm.schedule_type || "Regular"))}
              ${kv("Version preference", escapeHtml(mm.version_preference || "Oldest"))}
              ${kv("Version track preference", escapeHtml(mm.version_track || "Follow"))}
              ${kv("Next maintenance scheduled start", fmtDt(mm.time_scheduled))}
              ${kv("Next target version", escapeHtml(mm.target_version || d.engine_version || "-"))}
            </div>
          </div>
          <div class="line-section inst-card-place">
            <div class="line-section-head"><span style="color:var(--comp-accent);">DB System Information</span></div>
            <div class="line-kv-list">
              ${kv("Database version", escapeHtml(d.engine_version || "-"))}
            </div>
          </div>
        </div>`;
    }

    if (tabId === "endpoints") {
      const eps = d.endpoints || [];
      return `
        <div class="line-section inst-card-net">
          <div class="line-section-head"><span style="color:var(--vcn-accent);">Endpoints</span><span class="color-pill pill-vcn">${eps.length || 1} Endpoint(s)</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Endpoint</th><th>State</th><th>Modes</th><th>Type</th><th>Internal FQDN</th><th>Address</th><th>Database Port</th><th>X Protocol Port</th></tr></thead>
              <tbody>
                ${eps.length ? eps.map((ep, idx) => `
                  <tr>
                    <td>${idx === 0 ? "DB system primary" : `Endpoint ${idx + 1}`}</td>
                    <td>${_ociDbStatePill(ep.status)}</td>
                    <td>${escapeHtml((ep.modes || []).join(",") || "READ,WRITE")}</td>
                    <td>${escapeHtml(ep.resource_type || "Primary DB system")}</td>
                    <td>${escapeHtml(d.hostname_label && d.hostname_label !== "-" ? d.hostname_label : "-")}</td>
                    <td><span class="color-pill pill-neutral">${escapeHtml(ep.ip_address || "-")}</span></td>
                    <td>${escapeHtml(String(ep.port || d.port || 3306))}</td>
                    <td>${escapeHtml(String(md.port_x || 33060))}</td>
                  </tr>
                `).join("") : `<tr><td colspan="8" style="color:var(--text-muted);">No endpoints found.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>`;
    }

    if (tabId === "backups") {
      return `
        <div class="line-stack" style="gap:10px;">
          <div class="inst-detail-grid">
            <div class="line-section inst-card-place">
              <div class="line-section-head"><span style="color:var(--comp-accent);">Backup Plan</span></div>
              <div class="line-kv-list">
                ${kv("Automatic backups", escapeHtml(bp.automatic_backups || "Disabled"))}
                ${kv("Backup window", escapeHtml(bp.backup_window || "-"))}
                ${kv("Retention days", escapeHtml(String(bp.retention_days ?? 0)))}
                ${kv("Point-in-time recovery", escapeHtml(bp.pitr || "Disabled"))}
                ${kv("Soft delete", escapeHtml(bp.soft_delete || "Disabled"))}
                ${kv("Cross-region copy", escapeHtml(bp.cross_region_copy || "Disabled"))}
              </div>
            </div>
            <div class="line-section inst-card-compute">
              <div class="line-section-head"><span style="color:var(--rt-accent);">Deletion Plan</span></div>
              <div class="line-kv-list">
                ${kv("Automatic backup retention", escapeHtml(bp.auto_backup_retention || "Disabled"))}
                ${kv("Final backup", escapeHtml(bp.final_backup || "Disabled"))}
              </div>
            </div>
          </div>
          <div class="line-section inst-card-net">
            <div class="line-section-head"><span style="color:var(--vcn-accent);">Backups</span><span class="color-pill pill-vcn">${dbBkps.length} Backup(s)</span></div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Name</th><th>State</th><th>DB System</th><th>Size</th><th>Created</th><th>Retention Days</th><th>Creation Type</th></tr></thead>
                <tbody>
                  ${dbBkps.length ? dbBkps.map(b => `
                    <tr>
                      <td>${escapeHtml(b.display_name)}</td>
                      <td>${_ociDbStatePill(b.lifecycle_state)}</td>
                      <td>${escapeHtml(d.display_name || "-")}</td>
                      <td>${b.size_gb ? `${escapeHtml(String(b.size_gb))} GiB` : "-"}</td>
                      <td>${fmtDt(b.time_started)}</td>
                      <td>${escapeHtml(String(b.retention_days ?? "-"))}</td>
                      <td><span class="color-pill ${b.is_automatic ? "pill-subnet" : "pill-vcn"}">${escapeHtml(b.backup_type || "-")}</span></td>
                    </tr>
                  `).join("") : `<tr><td colspan="7" style="color:var(--text-muted);">No items to display.</td></tr>`}
                </tbody>
              </table>
            </div>
          </div>
        </div>`;
    }

    if (tabId === "monitoring") {
      if (typeof renderOciMetricsTabHtml === "function") {
        return renderOciMetricsTabHtml("mysql", d.id, "oci_mysql_database");
      }
      return `<div class="empty-state" style="padding:18px;">Monitoring chart engine not loaded.</div>`;
    }
  }

  if (d.service_family === "Autonomous Database") {
    const ad = d.adb_details || {};
    const tools = ad.tools || {};
    const khList = ad.key_history || [];
    const ocidShort = d.id ? `...${String(d.id).slice(-16)}` : "-";

    if (tabId === "details") {
      return `
        <div class="inst-detail-grid">
          <div class="line-stack" style="gap:10px;">
            <div class="line-section inst-card-place">
              <div class="line-section-head">
                <span style="color:var(--comp-accent);">General Information</span>
                <span class="color-pill pill-comp">${escapeHtml(d.region || "-")}</span>
              </div>
              <div class="line-kv-list">
                ${kv("Database name", escapeHtml(d.db_name || d.display_name || "-"))}
                ${kv("Workload type", escapeHtml(ad.workload_type || d.engine || "-"))}
                ${kv("Compartment", `<span class="color-pill pill-comp">${escapeHtml(d.compartment_name || "-")}</span>`)}
                ${kv("OCID", `<code title="${escapeAttr(d.id || "")}">${escapeHtml(ocidShort)}</code>`)}
                ${kv("Created", fmtDt(d.time_created))}
                ${kv("Database version", escapeHtml(d.engine_version || "-"))}
                ${kv("Database availability", _ociDbStatePill(d.lifecycle_state))}
                ${kv("Instance type", escapeHtml(ad.instance_type || "Paid"))}
                ${kv("Character set / National", `${escapeHtml(ad.character_set || "AL32UTF8")} / ${escapeHtml(ad.ncharacter_set || "AL16UTF16")}`)}
                ${kv("Auto start/stop schedule", escapeHtml(ad.auto_start_stop || "Disabled"))}
                ${kv("Mode", escapeHtml(ad.open_mode || "Read/write"))}
              </div>
            </div>
            <div class="line-section inst-card-compute">
              <div class="line-section-head">
                <span style="color:var(--rt-accent);">Resource Allocation &amp; Associated Services</span>
                <span class="color-pill pill-rt">${escapeHtml(String(d.compute_count ?? "-"))} ${escapeHtml(d.compute_model || "ECPU")}</span>
              </div>
              <div class="line-kv-list">
                ${kv("ECPU count", escapeHtml(String(d.compute_count ?? "-")))}
                ${kv("Compute auto scaling", d.auto_scaling ? "Enabled" : "Disabled")}
                ${kv("Storage", escapeHtml(d.storage_tb ? `${d.storage_tb} TB` : (d.storage_gb ? `${d.storage_gb} GB` : "-")))}
                ${kv("Storage auto scaling", d.storage_auto_scaling ? "Enabled" : "Disabled")}
                ${kv("Database Management", escapeHtml(ad.db_management || "Not Enabled"))}
                ${kv("Ops Insights", escapeHtml(ad.ops_insights || "Not Enabled"))}
                ${kv("Data Safe", escapeHtml(ad.data_safe || "Not Registered"))}
              </div>
            </div>
          </div>
          <div class="line-stack" style="gap:10px;">
            <div class="line-section inst-card-net">
              <div class="line-section-head"><span style="color:var(--vcn-accent);">Disaster Recovery &amp; Backup</span></div>
              <div class="line-kv-list">
                ${kv("Role", escapeHtml(d.role || "Primary"))}
                ${kv("Local DR", escapeHtml(ad.dr_local || "Backup-based"))}
                ${kv("Cross-region DR", escapeHtml(ad.dr_cross_region || "Not enabled"))}
                ${kv("Automatic backup retention", `${escapeHtml(String(ad.backup_retention_days ?? 60))} days`)}
                ${kv("Next long-term backup", ad.next_long_term_backup ? fmtDt(ad.next_long_term_backup) : "-")}
              </div>
            </div>
            <div class="line-section inst-card-agent">
              <div class="line-section-head"><span style="color:var(--nsg-accent);">Network &amp; Maintenance</span></div>
              <div class="line-kv-list">
                ${kv("Mutual TLS (mTLS)", d.mtls_required ? "Required" : "Optional")}
                ${kv("Access type", escapeHtml(ad.access_type || "Allow secure access from everywhere"))}
                ${kv("Access control list", ad.acl_enabled ? "Enabled" : "Disabled")}
                ${kv("Availability domain", escapeHtml(d.availability_domain || "-"))}
                ${kv("Patch level", escapeHtml(ad.patch_level || "Regular"))}
                ${kv("Customer contacts", escapeHtml(ad.customer_contacts || "None"))}
              </div>
            </div>
          </div>
        </div>`;
    }

    if (tabId === "adb_tools") {
      const toolRow = (name, url, alwaysEnabled = false) => {
        const enabled = alwaysEnabled || !!url;
        return `<tr><td>${escapeHtml(name)}</td><td>${_ociDbStatePill(enabled ? "ENABLED" : "DISABLED")}</td><td>${url ? `<code style="word-break:break-all;">${escapeHtml(url)}</code>` : "-"}</td></tr>`;
      };
      return `
        <div class="line-section inst-card-net">
          <div class="line-section-head"><span style="color:var(--vcn-accent);">Tool Configuration</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Tool / Service</th><th>Status</th><th>Public Access URL</th></tr></thead>
              <tbody>
                ${toolRow("Oracle APEX", tools.apex_url)}
                ${toolRow("Database Actions (SQL Developer)", tools.sql_dev_web_url)}
                ${toolRow("Graph Studio", tools.graph_studio_url)}
                ${toolRow("Oracle Machine Learning (OML)", tools.oml_url)}
                ${toolRow("Data Transforms", tools.data_transforms_url)}
                ${toolRow("Web Access (ORDS)", tools.ords_url)}
                ${toolRow("MongoDB API", tools.mongo_db_url)}
                ${toolRow("Spatial Studio", tools.spatial_studio_url)}
                ${toolRow("Essbase", tools.essbase_url)}
                ${toolRow("Model Context Protocol (MCP) Server", tools.mcp_url)}
                ${toolRow("Agent-to-Agent (A2A) Server", tools.a2a_url)}
                ${toolRow("SODA Drivers", "https://www.oracle.com/database/technologies/appdev/soda.html", true)}
              </tbody>
            </table>
          </div>
        </div>`;
    }

    if (tabId === "adb_keys") {
      return `
        <div class="line-section inst-card-place">
          <div class="line-section-head"><span style="color:var(--comp-accent);">Key History</span><span class="color-pill pill-comp">${khList.length} Key(s)</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Key Name</th><th>Activated</th></tr></thead>
              <tbody>
                ${khList.length ? khList.map(k => `<tr><td>${escapeHtml(k.key_name)}</td><td>${fmtDt(k.activated)}</td></tr>`).join("") : `<tr><td colspan="2" style="color:var(--text-muted);">No key history recorded.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>`;
    }

    if (tabId === "adb_dr") {
      const peers = (d.dataguard_details && d.dataguard_details.peer_db_ids) || [];
      return `
        <div class="line-section inst-card-net">
          <div class="line-section-head"><span style="color:var(--vcn-accent);">Disaster Recovery</span><span class="color-pill pill-vcn">${peers.length || 1} Peer(s)</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Peer Autonomous AI Database</th><th>Peer Role</th><th>State</th><th>Region</th><th>DR Type</th><th>Remote Backup Replication</th><th>Created</th></tr></thead>
              <tbody>
                ${peers.length ? peers.map(pid => `<tr><td><code>${escapeHtml(pid)}</code></td><td>Standby</td><td>${_ociDbStatePill("STANDBY")}</td><td>${escapeHtml(d.region || "-")}</td><td>${escapeHtml(ad.dr_local || "Backup-based")}</td><td>${escapeHtml(ad.dr_cross_region || "Disabled")}</td><td>${fmtDt(d.time_created)}</td></tr>`).join("") : `<tr><td>${escapeHtml(d.db_name || d.display_name)}</td><td>Backup copy</td><td>${_ociDbStatePill("STANDBY")}</td><td>${escapeHtml(d.region || "-")}</td><td>${escapeHtml(ad.dr_local || "Backup-based")}</td><td>${escapeHtml(ad.dr_cross_region || "Disabled")}</td><td>${fmtDt(d.time_created)}</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>`;
    }

    if (tabId === "adb_clones") {
      return `
        <div class="line-section inst-card-net">
          <div class="line-section-head"><span style="color:var(--vcn-accent);">Refreshable Clones</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Display Name</th><th>State</th><th>Database Name</th><th>Refresh Frequency</th><th>Data Lag</th><th>Region</th><th>Last Refresh</th></tr></thead>
              <tbody><tr><td colspan="7" style="color:var(--text-muted);">No items to display.</td></tr></tbody>
            </table>
          </div>
        </div>`;
    }

    if (tabId === "monitoring") {
      if (typeof renderOciMetricsTabHtml === "function") {
        return renderOciMetricsTabHtml("autonomous", d.id, "oci_autonomous_database");
      }
      return `<div class="empty-state" style="padding:18px;">Monitoring chart engine not loaded.</div>`;
    }
  }

  if (d.service_family === "Base Database Service") {
    const bd = d.base_details || {};
    const bdList = bd.databases || [];
    const nodes = d.child_nodes || [];
    const ocidShort = d.id ? `...${String(d.id).slice(-16)}` : "-";

    if (tabId === "details") {
      return `
        <div class="inst-detail-grid">
          <div class="line-stack" style="gap:10px;">
            <div class="line-section inst-card-place">
              <div class="line-section-head">
                <span style="color:var(--comp-accent);">General Information</span>
                <span class="color-pill pill-comp">${escapeHtml(d.region || "-")}</span>
              </div>
              <div class="line-kv-list">
                ${kv("Availability domain", escapeHtml(d.availability_domain || "-"))}
                ${kv("OCID", `<code title="${escapeAttr(d.id || "")}">${escapeHtml(ocidShort)}</code>`)}
                ${kv("Shape", escapeHtml(bd.shape || d.shape_name || "-"))}
                ${kv("ECPU / OCPU count", escapeHtml(String(bd.ecpu_count ?? d.compute_count ?? "-")))}
                ${kv("Created", fmtDt(d.time_created))}
                ${kv("Time zone", escapeHtml(bd.time_zone || "UTC"))}
                ${kv("Compartment", `<span class="color-pill pill-comp">${escapeHtml(d.compartment_name || "-")}</span>`)}
                ${kv("Oracle Database software edition", escapeHtml(bd.edition || d.engine_version || "-"))}
                ${kv("Available data storage", escapeHtml(bd.data_storage_gb ? `${bd.data_storage_gb} GB` : "-"))}
                ${kv("Recovery area storage", escapeHtml(bd.reco_storage_gb ? `${bd.reco_storage_gb} GB` : "-"))}
                ${kv("Total storage size", escapeHtml(bd.total_storage_gb ? `${bd.total_storage_gb} GB` : "-"))}
                ${kv("License type", escapeHtml(d.license_model || "-"))}
                ${kv("Diagnostics collection", bd.diagnostics_enabled ? "Enabled" : "Disabled")}
              </div>
            </div>
          </div>
          <div class="line-stack" style="gap:10px;">
            <div class="line-section inst-card-net">
              <div class="line-section-head">
                <span style="color:var(--vcn-accent);">Network</span>
                <span class="color-pill pill-vcn">Port ${escapeHtml(String(d.port || 1521))}</span>
              </div>
              <div class="line-kv-list">
                ${kv("VCN", `<span class="color-pill pill-vcn">${escapeHtml(d.vcn_name || "-")}</span>`)}
                ${kv("Client subnet", `<span class="color-pill pill-subnet">${escapeHtml(d.subnet_name || "-")}</span>`)}
                ${kv("Port", escapeHtml(String(d.port || 1521)))}
                ${kv("Hostname prefix", escapeHtml(bd.hostname_prefix || "-"))}
                ${kv("Host domain name", escapeHtml(bd.domain || "-"))}
                ${kv("SCAN DNS name", escapeHtml(bd.scan_dns_name || "Unavailable"))}
                ${kv("Network security groups", (d.nsg_names || []).length ? d.nsg_names.map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") : "-")}
              </div>
            </div>
            <div class="line-section inst-card-compute">
              <div class="line-section-head"><span style="color:var(--rt-accent);">Version</span></div>
              <div class="line-kv-list">
                ${kv("Grid Infrastructure software image", "Oracle supplied")}
                ${kv("Latest patch available", bd.patches_count ? `${bd.patches_count} Patch(es) available` : "System up to date")}
                ${kv("Unified Auditing", "Enabled")}
              </div>
            </div>
          </div>
        </div>`;
    }

    if (tabId === "base_dbs") {
      return `
        <div class="line-section inst-card-net">
          <div class="line-section-head"><span style="color:var(--vcn-accent);">Databases</span><span class="color-pill pill-vcn">${bdList.length} Database(s)</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>State</th><th>Database Unique Name</th><th>Database Version</th><th>Created</th></tr></thead>
              <tbody>
                ${bdList.length ? bdList.map(b => `<tr><td>${escapeHtml(b.name)}</td><td>${_ociDbStatePill(b.state)}</td><td><code>${escapeHtml(b.db_unique_name)}</code></td><td>${escapeHtml(b.version)}</td><td>${fmtDt(b.created)}</td></tr>`).join("") : `<tr><td colspan="5" style="color:var(--text-muted);">No databases reported yet.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>`;
    }

    if (tabId === "base_nodes") {
      return `
        <div class="line-section inst-card-net">
          <div class="line-section-head"><span style="color:var(--vcn-accent);">Nodes</span><span class="color-pill pill-vcn">${nodes.length} Node(s)</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>State</th><th>DNS Name</th><th>Private IP (IPv4)</th><th>Public IP (IPv4)</th><th>Software Storage</th><th>Fault Domain</th></tr></thead>
              <tbody>
                ${nodes.length ? nodes.map(nd => `<tr><td>${escapeHtml(nd.hostname)}</td><td>${_ociDbStatePill(nd.lifecycle_state)}</td><td><code>${escapeHtml(nd.dns_name || "-")}</code></td><td><span class="color-pill pill-neutral">${escapeHtml(nd.private_ip || "-")}</span></td><td>${escapeHtml(nd.public_ip || "-")}</td><td>${nd.software_storage_gb ? `${escapeHtml(String(nd.software_storage_gb))} GB` : "-"}</td><td>${escapeHtml(nd.fault_domain || "-")}</td></tr>`).join("") : `<tr><td colspan="7" style="color:var(--text-muted);">No nodes reported yet.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>`;
    }

    if (tabId === "base_console") {
      return `<div class="line-section inst-card-net"><div class="line-section-head"><span style="color:var(--vcn-accent);">Console Connections</span></div><div class="empty-state" style="padding:14px;">No items to display.</div></div>`;
    }

    if (tabId === "base_updates_os" || tabId === "base_updates_gi") {
      const lbl = tabId === "base_updates_os" ? "Updates (OS)" : "Updates (GI)";
      return `
        <div class="line-section inst-card-compute">
          <div class="line-section-head"><span style="color:var(--rt-accent);">${lbl}</span><span class="color-pill pill-rt">${bd.patches_count ? `${bd.patches_count} Available` : "Up to date"}</span></div>
          <div class="line-kv-list">
            ${kv("Description", tabId === "base_updates_os" ? "Oracle Linux" : "Grid Infrastructure")}
            ${kv("Status", bd.patches_count ? `${bd.patches_count} Patch(es) available` : "Available / Up to date")}
          </div>
        </div>`;
    }

    if (tabId === "monitoring") {
      if (typeof renderOciMetricsTabHtml === "function") {
        return renderOciMetricsTabHtml("base_db", d.id, "oci_database");
      }
      return `<div class="empty-state" style="padding:18px;">Monitoring chart engine not loaded.</div>`;
    }
  }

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
    if (d.service_family === "NoSQL Database" && typeof renderOciMetricsTabHtml === "function") {
      return renderOciMetricsTabHtml("nosql", d.id, "oci_nosql");
    }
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
  const _isNotDeleted = (x) => !["DELETED", "TERMINATED"].includes(String((x && (x.lifecycle_state || x.state)) || "").toUpperCase());
  const dbsAll = (ociDbData.databases || []).filter(_isNotDeleted);
  const bkpsAll = (ociDbData.backups || []).filter(_isNotDeleted);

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
    multicloud: d => d.service_family === "Database Multicloud Integrations",
    mysql_aws: d => d.service_family === "MySQL HeatWave AWS",
    nosql: d => d.service_family === "NoSQL Database"
  };

  const filteredDbs = dbsAll.filter(baseFilter).filter(tabFamilyFilter[ociDbTopTab] || (() => true));
  const filteredBkps = bkpsAll.filter(baseFilter);

  const countMap = {
    all: dbsAll.length,
    databases: dbsAll.length,
    oracle_ai: dbsAll.filter(d => tabFamilyFilter.autonomous(d) || tabFamilyFilter.base(d) || tabFamilyFilter.exadata(d) || tabFamilyFilter.multicloud(d)).length,
    databases_grp: dbsAll.filter(d => tabFamilyFilter.mysql(d) || tabFamilyFilter.postgresql(d) || tabFamilyFilter.mysql_aws(d) || tabFamilyFilter.nosql(d)).length,
    autonomous: dbsAll.filter(tabFamilyFilter.autonomous).length,
    base: dbsAll.filter(tabFamilyFilter.base).length,
    mysql: dbsAll.filter(tabFamilyFilter.mysql).length,
    postgresql: dbsAll.filter(tabFamilyFilter.postgresql).length,
    exadata: dbsAll.filter(tabFamilyFilter.exadata).length,
    multicloud: dbsAll.filter(tabFamilyFilter.multicloud).length,
    mysql_aws: dbsAll.filter(tabFamilyFilter.mysql_aws).length,
    nosql: dbsAll.filter(tabFamilyFilter.nosql).length,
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
                ${d.service_family !== "Autonomous Database" ? `<span class="color-pill pill-neutral">IP: ${escapeHtml(d.endpoint || "-")}</span>` : ""}
                <span class="color-pill pill-neutral">${escapeHtml(d.region || "-")}</span>
                ${_ociDbStatePill(d.lifecycle_state)}
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="inner-tabs" id="ociDbTabs-${safeDomId}">
                ${(d.service_family === "OCI PostgreSQL" ? OCI_PG_INSPECTOR_TABS : (d.service_family === "Autonomous Database" ? OCI_ADB_INSPECTOR_TABS : (d.service_family === "Base Database Service" ? OCI_BASE_INSPECTOR_TABS : OCI_DB_INSPECTOR_TABS))).map(t => `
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
        ${OCI_DB_PRIMARY_GROUPS.map(grp => `
          <button type="button" class="net-tab ${ociDbCategoryGroup === grp.id ? "active" : ""}" data-tab="${grp.id}" onclick="setOciDbCategoryGroup('${grp.id}')">
            ${typeof tabIconSvg==="function"?tabIconSvg(grp.id):""}<span>${escapeHtml(grp.label)}</span>
            <span class="tab-count">${countMap[grp.id] || 0}</span>
          </button>
        `).join("")}
      </div>

      ${OCI_DB_SUB_TABS[ociDbCategoryGroup] ? `
        <div class="inner-tabs" style="margin-top:-2px;margin-bottom:4px;">
          ${OCI_DB_SUB_TABS[ociDbCategoryGroup].map(tab => `
            <button type="button" class="inner-tab ${ociDbTopTab === tab.id ? "active" : ""}" data-tab="${tab.id}" onclick="setOciDbTopTab('${tab.id}')">
              <span>${escapeHtml(tab.label)}</span>
              <span class="tab-count">${countMap[tab.id] || 0}</span>
            </button>
          `).join("")}
        </div>
      ` : ""}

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
