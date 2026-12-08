/* ============================================================================
 * AWS Module (frontend/aws.js)
 * Cleanly separated from OCI UI & collector logic.
 * Zero mock data: renders strictly live data synced from AWS STS & EC2 VPC APIs.
 * ============================================================================ */

const AWS_VPC_TABS = [
  { id: "vpcs", label: "Your VPCs" },
  { id: "subnets", label: "Subnets" },
  { id: "route_tables", label: "Route Tables" },
  { id: "security_groups", label: "Security Groups" },
  { id: "network_acls", label: "Network ACLs" },
  { id: "gateways", label: "Gateways & Peering" },
  { id: "endpoints", label: "VPC Endpoints" }
];

const AWS_REGIONS_LIST = [
  { code: "us-east-1", name: "US East (N. Virginia)", color: "#2563eb" },
  { code: "us-east-2", name: "US East (Ohio)", color: "#2563eb" },
  { code: "us-west-1", name: "US West (N. California)", color: "#0284c7" },
  { code: "us-west-2", name: "US West (Oregon)", color: "#0284c7" },
  { code: "ap-south-1", name: "Asia Pacific (Mumbai)", color: "#d97706" },
  { code: "ap-south-2", name: "Asia Pacific (Hyderabad)", color: "#d97706" },
  { code: "ap-southeast-1", name: "Asia Pacific (Singapore)", color: "#059669" },
  { code: "ap-southeast-2", name: "Asia Pacific (Sydney)", color: "#059669" },
  { code: "ap-southeast-3", name: "Asia Pacific (Jakarta)", color: "#059669" },
  { code: "ap-northeast-1", name: "Asia Pacific (Tokyo)", color: "#7c3aed" },
  { code: "ap-northeast-2", name: "Asia Pacific (Seoul)", color: "#7c3aed" },
  { code: "ap-northeast-3", name: "Asia Pacific (Osaka)", color: "#7c3aed" },
  { code: "ca-central-1", name: "Canada (Central)", color: "#dc2626" },
  { code: "eu-central-1", name: "Europe (Frankfurt)", color: "#4f46e5" },
  { code: "eu-central-2", name: "Europe (Zurich)", color: "#4f46e5" },
  { code: "eu-west-1", name: "Europe (Ireland)", color: "#0d9488" },
  { code: "eu-west-2", name: "Europe (London)", color: "#0d9488" },
  { code: "eu-west-3", name: "Europe (Paris)", color: "#0d9488" },
  { code: "eu-north-1", name: "Europe (Stockholm)", color: "#0d9488" },
  { code: "eu-south-1", name: "Europe (Milan)", color: "#0d9488" },
  { code: "me-south-1", name: "Middle East (Bahrain)", color: "#ea580c" },
  { code: "me-central-1", name: "Middle East (UAE)", color: "#ea580c" },
  { code: "sa-east-1", name: "South America (São Paulo)", color: "#16a34a" },
  { code: "af-south-1", name: "Africa (Cape Town)", color: "#9333ea" }
];

let activeCloudProvider = sessionStorage.getItem("nmon_cloud_provider") || "OCI";
let activeAwsNetTab = sessionStorage.getItem("nmon_aws_net_tab") || "vpcs";
let activeAwsCompTab = sessionStorage.getItem("nmon_aws_comp_tab") || "instances";

const AWS_COMPUTE_TABS = [
  { id: "instances", label: "EC2 Instances" },
  { id: "maintenance_events", label: "Scheduled Events" },
  { id: "dedicated_hosts", label: "Dedicated Hosts" },
  { id: "launch_templates", label: "Launch Templates" },
  { id: "auto_scaling_groups", label: "Auto Scaling Groups" },
  { id: "placement_groups", label: "Placement Groups" },
  { id: "capacity_reservations", label: "Capacity Reservations" },
  { id: "amis", label: "AMIs & Key Pairs" }
];

let awsAccounts = [];
let awsVpcData = {
  summary: {
    vpcs: 0, subnets: 0, route_tables: 0,
    security_groups: 0, sg_rules: 0,
    network_acls: 0, nacl_rules: 0,
    gateways: 0, endpoints: 0
  },
  sync_info: { last_sync_at: null, next_sync_at: null, sync_interval_minutes: 60, last_error: "", account_results: [] },
  vpcs: [],
  subnets: [],
  route_tables: [],
  security_groups: [],
  network_acls: [],
  gateways: [],
  endpoints: []
};

let awsAccountFilter = "ALL";
let awsRegionFilter = "ALL";
let awsVpcFilter = "ALL";
let awsGatewayTypeFilter = "ALL";
let awsSearchFilter = "";
let awsIsSyncing = false;
let awsApiError = "";
let awsValidatedInfo = null;

let expandedAwsVpcGroups = new Set();
let expandedAwsSubCards = new Set();
let awsVpcInnerTab = {};

let awsComputeData = {
  summary: {
    instances: 0, instances_running: 0, maintenance_events: 0,
    dedicated_hosts: 0, launch_templates: 0, auto_scaling_groups: 0,
    placement_groups: 0, capacity_reservations: 0, amis: 0, key_pairs: 0
  },
  sync_info: { last_sync_at: null, next_sync_at: null, sync_interval_minutes: 60, last_error: "", account_results: [] },
  instances: [],
  maintenance_events: [],
  dedicated_hosts: [],
  launch_templates: [],
  auto_scaling_groups: [],
  placement_groups: [],
  capacity_reservations: [],
  amis: [],
  key_pairs: []
};
let awsCompAccountFilter = "ALL";
let awsCompRegionFilter = "ALL";
let awsCompVpcFilter = "ALL";
let awsCompStateFilter = "ALL";
let awsCompSearchFilter = "";
let awsCompIsSyncing = false;
let expandedAwsCompItems = new Set();
let awsCompInnerTab = {};

function updateCloudProviderChrome() {
  const ociCard = document.getElementById("oracleCloudCard");
  const awsCard = document.getElementById("awsCloudCard");
  const ociBadge = document.getElementById("oracleActiveBadge");
  const awsBadge = document.getElementById("awsActiveBadge");
  const pillOci = document.getElementById("cloudPillOci");
  const pillAws = document.getElementById("cloudPillAws");

  const isAws = activeCloudProvider === "AWS";
  if (ociCard) {
    ociCard.classList.toggle("cloud-selected-oci", !isAws);
    ociCard.style.borderColor = "";
    ociCard.style.boxShadow = "";
  }
  if (awsCard) {
    awsCard.classList.toggle("cloud-selected-aws", isAws);
    awsCard.style.borderColor = "";
    awsCard.style.boxShadow = "";
  }
  if (ociBadge) {
    ociBadge.textContent = !isAws ? "Selected" : "Active";
    ociBadge.className = !isAws ? "badge-active" : "color-pill pill-neutral";
  }
  if (awsBadge) {
    awsBadge.textContent = isAws ? "Selected" : "Active";
    awsBadge.className = isAws ? "badge-active" : "color-pill pill-neutral";
  }
  if (pillOci) pillOci.classList.toggle("active", !isAws);
  if (pillAws) pillAws.classList.toggle("active", isAws);
}

function selectCloudProvider(provider, fromCard = false) {
  activeCloudProvider = provider === "AWS" ? "AWS" : "OCI";
  sessionStorage.setItem("nmon_cloud_provider", activeCloudProvider);
  updateCloudProviderChrome();

  if (fromCard) {
    if (activeCloudProvider === "AWS" && awsAccounts.length === 0) {
      if (currentPage !== "Settings") switchPage("Settings");
      openAwsModal();
      return;
    }
    if (activeCloudProvider === "OCI" && ociTenancies.length === 0) {
      if (currentPage !== "Settings") switchPage("Settings");
      openOciModal();
      return;
    }
  }
  renderPage(true);
}

function handleAwsCardClick() {
  selectCloudProvider("AWS", true);
}

function updateAwsCardSummary() {
  const el = document.getElementById("awsCountText");
  if (!el) return;
  if (awsAccounts.length === 0) {
    el.textContent = "Click to configure auth";
  } else {
    const enabledCount = awsAccounts.filter(a => a.enabled).length;
    el.textContent = `${awsAccounts.length} configured (${enabledCount} enabled)`;
  }
  updateCloudProviderChrome();
}

async function fetchAwsAccounts(shouldRender = true) {
  awsApiError = "";
  try {
    const res = await fetch(`${API_BASE}/aws/accounts`);
    if (!res.ok) throw new Error(`API returned status ${res.status}`);
    awsAccounts = await res.json();
  } catch (err) {
    awsApiError = `Failed to load AWS accounts from ${API_BASE}/aws/accounts.`;
  }
  updateAwsCardSummary();
  if (shouldRender) renderPage(false);
}

async function fetchAwsVpcData(shouldRender = true) {
  try {
    const res = await fetch(`${API_BASE}/aws/vpc`);
    if (res.ok) {
      awsVpcData = await res.json();
    }
  } catch (err) {
    // Handled cleanly in UI banner
  }
  if (shouldRender && activeCloudProvider === "AWS" && (currentPage === "Networking" || currentPage === "Dashboard")) {
    renderPage(false);
  }
}

async function syncAwsVpcNow() {
  if (awsIsSyncing) return;
  awsIsSyncing = true;
  awsApiError = "";
  renderPage(false);
  try {
    const res = await fetch(`${API_BASE}/aws/vpc/sync`, { method: "POST" });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `AWS VPC sync failed (${res.status})`);
    }
    awsVpcData = await res.json();
    await fetchAwsAccounts(false);
  } catch (err) {
    awsApiError = err.message || "Failed to sync AWS VPC resources.";
  } finally {
    awsIsSyncing = false;
    renderPage(false);
  }
}

async function fetchAwsComputeData(shouldRender = true) {
  try {
    const res = await fetch(`${API_BASE}/aws/compute`);
    if (res.ok) {
      awsComputeData = await res.json();
    }
  } catch (err) {
    // Handled cleanly in UI banner
  }
  if (shouldRender && activeCloudProvider === "AWS") {
    if (currentPage === "Instances") {
      const mainEl = document.getElementById("mainContent");
      const prevScroll = mainEl ? mainEl.scrollTop : 0;
      const bodyEl = document.getElementById("awsCompTabBody");
      if (bodyEl && document.activeElement?.id !== "awsCompSearchBox") {
        renderAwsComputeBodyOnly(false);
      } else if (!bodyEl) {
        renderPage(false);
      }
      if (mainEl) mainEl.scrollTop = prevScroll;
    } else if (currentPage === "Dashboard") {
      renderPage(false);
    }
  }
}

async function syncAwsComputeNow() {
  if (awsCompIsSyncing) return;
  awsCompIsSyncing = true;
  awsApiError = "";
  renderPage(false);
  try {
    const res = await fetch(`${API_BASE}/aws/compute/sync`, { method: "POST" });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `AWS Compute sync failed (${res.status})`);
    }
    awsComputeData = await res.json();
    await fetchAwsAccounts(false);
  } catch (err) {
    awsApiError = err.message || "Failed to sync AWS EC2 Compute resources.";
  } finally {
    awsCompIsSyncing = false;
    renderPage(false);
  }
}

async function syncAwsAllNow() {
  await Promise.all([syncAwsVpcNow(), syncAwsComputeNow()]);
}

function setAwsNetTab(tabId) {
  activeAwsNetTab = tabId;
  sessionStorage.setItem("nmon_aws_net_tab", tabId);
  awsGatewayTypeFilter = "ALL";
  renderAwsNetworkingControlsAndBody(true);
}

function toggleAwsVpcGroup(key) {
  if (expandedAwsVpcGroups.has(key)) expandedAwsVpcGroups.delete(key);
  else expandedAwsVpcGroups.add(key);
  renderAwsNetworkingBodyOnly(false);
}

function toggleAwsSubCard(key) {
  if (expandedAwsSubCards.has(key)) expandedAwsSubCards.delete(key);
  else expandedAwsSubCards.add(key);
  renderAwsNetworkingBodyOnly(false);
}

function setAwsVpcInnerTab(vpcKey, tabKey) {
  awsVpcInnerTab[vpcKey] = tabKey;
  renderAwsNetworkingBodyOnly(false);
}

function expandAllAwsVisibleGroups() {
  document.querySelectorAll("[data-aws-vpc-key]").forEach(el => {
    const key = el.getAttribute("data-aws-vpc-key");
    if (key) expandedAwsVpcGroups.add(key);
  });
  renderAwsNetworkingBodyOnly(false);
}

function collapseAllAwsGroups() {
  expandedAwsVpcGroups.clear();
  expandedAwsSubCards.clear();
  renderAwsNetworkingBodyOnly(false);
}

function isAwsFilteredActive() {
  return awsVpcFilter !== "ALL" || awsSearchFilter.trim() !== "";
}

function selectAwsFilter(kind, value) {
  closeAllDropdowns();
  if (kind === "account") {
    awsAccountFilter = value;
    awsVpcFilter = "ALL";
  } else if (kind === "region") {
    awsRegionFilter = value;
    awsVpcFilter = "ALL";
  } else if (kind === "vpc") {
    awsVpcFilter = value;
  }
  renderAwsNetworkingControlsAndBody(false);
}

function buildAwsGraphicDropdown(id, kind, selectedValue, options, dotColor) {
  const active = options.find(o => o.value === selectedValue) || options[0] || { label: "All", color: dotColor };
  const optsHtml = options.map(opt => `
    <button type="button" class="graphic-option ${opt.value === selectedValue ? "selected" : ""}" onclick="selectAwsFilter('${kind}', '${escapeAttr(opt.value)}')">
      <span class="dot-indicator" style="background-color:${opt.color || dotColor};"></span>
      <span>${escapeHtml(opt.label)}</span>
    </button>
  `).join("");
  return `
    <div class="graphic-select" id="dd-${id}">
      <button type="button" class="graphic-select-btn" onclick="toggleGraphicDropdown('${id}', event)">
        <span style="display:flex;align-items:center;gap:8px;overflow:hidden;">
          <span class="dot-indicator" style="background-color:${active.color || dotColor};"></span>
          <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(active.label)}</span>
        </span>
        ${chevronSvg()}
      </button>
      <div class="graphic-select-menu">${optsHtml}</div>
    </div>
  `;
}

// ==================== AWS AUTHENTICATION MODAL ====================

function renderAwsRegionPicker(selectedCode) {
  const wrap = document.getElementById("awsRegionPickerWrap");
  if (!wrap) return;
  const active = AWS_REGIONS_LIST.find(r => r.code === selectedCode) || AWS_REGIONS_LIST[0];
  const optsHtml = AWS_REGIONS_LIST.map(r => `
    <button type="button" class="graphic-option ${r.code === active.code ? "selected" : ""}" onclick="selectAwsRegionOption('${escapeAttr(r.code)}')">
      <span style="display:flex;align-items:center;gap:8px;min-width:0;">
        <span class="dot-indicator" style="background-color:${r.color};"></span>
        <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(r.name)}</span>
      </span>
      <span class="color-pill pill-neutral" style="font-size:11.5px;">${escapeHtml(r.code)}</span>
    </button>
  `).join("");

  wrap.innerHTML = `
    <div class="graphic-select" id="dd-awsRegionModal" style="width:100%;min-width:0;">
      <button type="button" class="graphic-select-btn" onclick="toggleGraphicDropdown('awsRegionModal', event)" style="height:38px;background-color:var(--bg-page);">
        <span class="graphic-select-label">
          <span class="dot-indicator" style="background-color:${active.color};"></span>
          <span>${escapeHtml(active.name)}</span>
          <span class="color-pill pill-neutral" style="font-size:11.5px;">${escapeHtml(active.code)}</span>
        </span>
        ${chevronSvg()}
      </button>
      <div class="graphic-select-menu" style="width:100%;max-width:none;max-height:220px;z-index:80;">
        ${optsHtml}
      </div>
    </div>
  `;
}

function selectAwsRegionOption(regionCode) {
  closeAllDropdowns();
  const input = document.getElementById("awsRegion");
  if (input) input.value = regionCode;
  renderAwsRegionPicker(regionCode);
  invalidateAwsCheck();
}

function invalidateAwsCheck() {
  awsValidatedInfo = null;
  const saveBtn = document.getElementById("awsSaveBtn");
  const okBox = document.getElementById("awsModalSuccessBox");
  if (saveBtn) saveBtn.style.display = "none";
  if (okBox) okBox.style.display = "none";
}

function showAwsModalError(msg) {
  const box = document.getElementById("awsModalErrorBox");
  if (!box) return;
  if (!msg) {
    box.style.display = "none";
    box.textContent = "";
  } else {
    box.style.display = "block";
    box.textContent = msg;
  }
}

function showAwsModalSuccess(info) {
  const box = document.getElementById("awsModalSuccessBox");
  const saveBtn = document.getElementById("awsSaveBtn");
  if (box) {
    box.style.display = "block";
    const aliasPart = info.account_alias ? ` · Alias: ${info.account_alias}` : "";
    box.innerHTML = `
      <strong>AWS Authenticated</strong> — Account ID: <code>${escapeHtml(info.account_id)}</code>${escapeHtml(aliasPart)}<br/>
      <span style="font-size:12.5px;">Caller ARN: ${escapeHtml(info.caller_arn)} · Region: ${escapeHtml(info.region)}</span>
    `;
  }
  if (saveBtn) saveBtn.style.display = "inline-flex";
}

function openAwsModal(record = null) {
  showAwsModalError("");
  invalidateAwsCheck();
  const titleEl = document.getElementById("awsModalTitleText");
  const hint = document.getElementById("awsSecretHint");

  if (record) {
    if (titleEl) titleEl.textContent = `Edit AWS Account: ${record.account_id || record.region || ""}`;
    document.getElementById("awsEditId").value = record.id || "";
    document.getElementById("awsAccessKeyId").value = record.access_key_id || "";
    document.getElementById("awsSecretAccessKey").value = "";
    const reg = record.region || "us-east-1";
    document.getElementById("awsRegion").value = reg;
    renderAwsRegionPicker(reg);
    if (hint) {
      hint.style.display = "block";
      hint.textContent = "Leave Secret Access Key blank to keep existing stored key, or enter a new one.";
    }
  } else {
    if (titleEl) titleEl.textContent = "AWS Account Authentication";
    document.getElementById("awsForm").reset();
    document.getElementById("awsEditId").value = "";
    document.getElementById("awsRegion").value = "us-east-1";
    renderAwsRegionPicker("us-east-1");
    if (hint) {
      hint.style.display = "none";
      hint.textContent = "";
    }
  }

  document.getElementById("awsModal").classList.add("open");
}

function closeAwsModal() {
  closeAllDropdowns();
  document.getElementById("awsModal").classList.remove("open");
}

function editAwsAccount(id) {
  const rec = awsAccounts.find(a => a.id === id);
  if (rec) openAwsModal(rec);
}

function collectAwsFormPayload() {
  const primaryRegion = (document.getElementById("awsRegion")?.value || "us-east-1").trim();
  return {
    auth_mode: "access_key",
    access_key_id: (document.getElementById("awsAccessKeyId")?.value || "").trim(),
    secret_access_key: (document.getElementById("awsSecretAccessKey")?.value || "").trim(),
    region: primaryRegion,
    regions: [primaryRegion],
    sync_all_regions: false,
    edit_id: document.getElementById("awsEditId")?.value || null
  };
}

async function validateAwsCredentialsStep() {
  showAwsModalError("");
  invalidateAwsCheck();
  const btn = document.getElementById("awsValidateBtn");
  btn.disabled = true;
  btn.textContent = "Validating...";

  const payload = collectAwsFormPayload();
  try {
    const res = await fetch(`${API_BASE}/aws/accounts/validate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.valid) {
      awsValidatedInfo = data;
      showAwsModalSuccess(data);
    } else {
      showAwsModalError(data.detail || "AWS credential validation failed.");
    }
  } catch (err) {
    showAwsModalError(`Cannot reach backend API at ${API_BASE}.`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Validate";
  }
}

async function saveAwsCredentialsStep() {
  if (!awsValidatedInfo) {
    showAwsModalError("Please click Validate first.");
    return;
  }
  showAwsModalError("");
  const btn = document.getElementById("awsSaveBtn");
  btn.disabled = true;
  btn.textContent = "Saving & Syncing...";

  const editId = document.getElementById("awsEditId").value;
  const payload = collectAwsFormPayload();
  delete payload.edit_id;

  const url = editId ? `${API_BASE}/aws/accounts/${encodeURIComponent(editId)}` : `${API_BASE}/aws/accounts`;
  const method = editId ? "PUT" : "POST";

  try {
    const res = await fetch(url, {
      method,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    if (res.ok) {
      closeAwsModal();
      activeCloudProvider = "AWS";
      sessionStorage.setItem("nmon_cloud_provider", "AWS");
      await Promise.all([fetchAwsAccounts(false), fetchAwsVpcData(false), fetchAwsComputeData(false)]);
      updateCloudProviderChrome();
      renderPage(false);
    } else {
      const err = await res.json().catch(() => ({}));
      showAwsModalError(err.detail || "Failed to save AWS account.");
    }
  } catch (err) {
    showAwsModalError(`Cannot reach backend API at ${API_BASE}.`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Save";
  }
}

async function toggleAwsAccount(id) {
  try {
    const res = await fetch(`${API_BASE}/aws/accounts/${encodeURIComponent(id)}/toggle`, { method: "PATCH" });
    if (!res.ok) throw new Error("Toggle failed");
    await Promise.all([fetchAwsAccounts(false), fetchAwsVpcData(false), fetchAwsComputeData(false)]);
    renderPage(false);
  } catch (err) {
    awsApiError = "Failed to toggle AWS account status.";
    renderPage(false);
  }
}

async function deleteAwsAccount(id) {
  if (!confirm("Delete this AWS account configuration?")) return;
  try {
    const res = await fetch(`${API_BASE}/aws/accounts/${encodeURIComponent(id)}`, { method: "DELETE" });
    if (!res.ok) throw new Error("Delete failed");
    await Promise.all([fetchAwsAccounts(false), fetchAwsVpcData(false), fetchAwsComputeData(false)]);
    renderPage(false);
  } catch (err) {
    awsApiError = "Failed to delete AWS account configuration.";
    renderPage(false);
  }
}

// ==================== AWS SETTINGS SECTION ====================

function renderAwsSettingsSection() {
  const errHtml = awsApiError
    ? `<div class="alert-error" style="margin-top:12px;"><span>${escapeHtml(awsApiError)}</span><button class="btn-secondary" onclick="fetchAwsAccounts(true)">Retry</button></div>`
    : "";

  let listHtml = "";
  if (awsAccounts.length === 0) {
    listHtml = `
      <div class="empty-state">
        No AWS account configured yet.<br/>
        Click <strong>+ Add AWS Account</strong> or the AWS logo above to authenticate with your AWS Access Key ID, Secret Access Key, and Primary Region.
      </div>
    `;
  } else {
    const rows = awsAccounts.map(a => `
      <tr>
        <td>
          <div style="display:flex;align-items:center;gap:8px;">
            <span class="color-pill" style="background:rgba(255,153,0,0.16);color:#d97706;">AWS</span>
            <div>
              <div>${escapeHtml(a.account_label || a.account_name || a.account_id || "-")}</div>
              <div style="font-size:11.5px;color:var(--text-muted);">Account ID: ${escapeHtml(a.account_id || "-")}</div>
            </div>
          </div>
        </td>
        <td><span class="color-pill pill-neutral">${escapeHtml(a.auth_mode || "access_key")}</span></td>
        <td style="font-size:12.5px;">${escapeHtml(a.caller_arn || a.access_key_masked || "-")}</td>
        <td>${a.sync_all_regions ? `<span class="color-pill pill-subnet">All Enabled (${(a.enabled_regions || []).length})</span>` : escapeHtml((a.regions || [a.region]).join(", "))}</td>
        <td>
          <span class="status-pill ${a.enabled ? "status-enabled" : "status-disabled"}">
            ${a.enabled ? "Enabled" : "Disabled"}
          </span>
        </td>
        <td>
          <div class="action-group">
            <button class="btn-secondary" onclick="toggleAwsAccount('${escapeAttr(a.id)}')">${a.enabled ? "Disable" : "Enable"}</button>
            <button class="btn-secondary" onclick="editAwsAccount('${escapeAttr(a.id)}')">Edit</button>
            <button class="btn-danger" onclick="deleteAwsAccount('${escapeAttr(a.id)}')">Delete</button>
          </div>
        </td>
      </tr>
    `).join("");

    listHtml = `
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>AWS Account</th>
              <th>Auth Mode</th>
              <th>Caller ARN / Key</th>
              <th>Regions</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `;
  }

  return `
    <div style="margin-top:24px;padding-top:18px;border-top:1px solid var(--border-color);">
      ${errHtml}
      <div class="section-header">
        <button type="button" class="section-title-btn" onclick="openAwsModal()" title="Click to add AWS account auth">
          <span class="color-pill" style="background:rgba(255,153,0,0.18);color:#d97706;">AWS</span>
          <span>Configured Amazon Web Services Accounts (${awsAccounts.length})</span>
        </button>
        <button type="button" class="btn-primary" style="background:#d97706;border-color:#d97706;" onclick="openAwsModal()">+ Add AWS Account</button>
      </div>
      ${listHtml}
    </div>
  `;
}

// ==================== AWS DASHBOARD & INTERACTIVE ROTATOR ====================

let awsDashRotatorItems = [];
let awsDashHoveredIdx = -1;
let awsDashPinnedIdx = -1;
let awsDashExpandedVpcs = new Set();

function toggleAwsDashVpc(vpcKey) {
  if (awsDashExpandedVpcs.has(vpcKey)) awsDashExpandedVpcs.delete(vpcKey);
  else awsDashExpandedVpcs.add(vpcKey);
  const idx = awsDashHoveredIdx >= 0 ? awsDashHoveredIdx : awsDashPinnedIdx;
  const item = awsDashRotatorItems[idx];
  const detailBox = document.getElementById("awsDashRotDetailBox");
  if (item && detailBox) detailBox.innerHTML = renderAwsDashDetailHtml(item);
}

function selectAwsDashCategory(idx) {
  awsDashPinnedIdx = idx;
  const item = awsDashRotatorItems[idx];
  const hasSlice = !!(item && item.count > 0);
  const segGrp = document.getElementById("awsDashRotSegGroup");
  if (segGrp) segGrp.style.display = hasSlice ? "block" : "none";
  const orbit = document.getElementById("awsDashRotatorOrbit");
  if (orbit) orbit.style.display = hasSlice ? "block" : "none";
  document.querySelectorAll(".aws-dash-rotator-seg").forEach(el => {
    el.style.display = Number(el.getAttribute("data-idx")) === idx ? "block" : "none";
  });
  awsDashRotatorHover(idx);
}

function clearAwsDashRotatorPreview() {
  awsDashPinnedIdx = -1;
  const segGrp = document.getElementById("awsDashRotSegGroup");
  if (segGrp) segGrp.style.display = "none";
  const orbit = document.getElementById("awsDashRotatorOrbit");
  if (orbit) orbit.style.display = "none";
  awsDashRotatorLeave();
}

function buildAwsDashboardInventory() {
  const vpcs = awsVpcData.vpcs || [];
  const subnets = awsVpcData.subnets || [];
  const rts = awsVpcData.route_tables || [];
  const sgs = awsVpcData.security_groups || [];
  const nacls = awsVpcData.network_acls || [];
  const gws = awsVpcData.gateways || [];
  const eps = awsVpcData.endpoints || [];

  const netTotal = vpcs.length + subnets.length + rts.length + sgs.length + nacls.length + gws.length + eps.length;
  const netParts = [
    vpcs.length ? `${vpcs.length} VPC(s)` : "",
    subnets.length ? `${subnets.length} Subnet(s)` : "",
    rts.length ? `${rts.length} Route Table(s)` : "",
    sgs.length ? `${sgs.length} SG(s)` : "",
    nacls.length ? `${nacls.length} NACL(s)` : "",
    gws.length ? `${gws.length} GW` : "",
    eps.length ? `${eps.length} Endpoint(s)` : ""
  ].filter(Boolean);

  const insts = awsComputeData.instances || [];
  const instRun = insts.filter(i => String(i.state || "").toLowerCase() === "running").length;
  const instStop = insts.filter(i => ["stopped", "terminated", "shutting-down"].includes(String(i.state || "").toLowerCase())).length;
  const instWarn = Math.max(0, insts.length - instRun - instStop);

  const pubSubnets = subnets.filter(s => s.subnet_access === "Public").length;
  const privSubnets = subnets.length - pubSubnets;

  const lts = awsComputeData.launch_templates || [];
  const asgs = awsComputeData.auto_scaling_groups || [];
  const hosts = awsComputeData.dedicated_hosts || [];
  const capRes = awsComputeData.capacity_reservations || [];
  const pgs = awsComputeData.placement_groups || [];
  const amis = awsComputeData.amis || [];
  const kps = awsComputeData.key_pairs || [];

  const compExtrasTotal = lts.length + asgs.length + hosts.length + capRes.length + pgs.length + amis.length + kps.length;
  const secTotal = sgs.length + nacls.length;
  const gwEpTotal = gws.length + eps.length;

  const snmpTargets = (typeof snmpData !== "undefined" && snmpData.targets) ? snmpData.targets : [];
  const snmpHealthy = snmpTargets.filter(t => t.status === "Healthy").length;
  const snmpWarn = snmpTargets.filter(t => t.status === "Warning").length;
  const snmpCrit = snmpTargets.filter(t => t.status === "Critical" || t.status === "Down").length;

  const fws = (typeof fwDevices !== "undefined" ? fwDevices : []) || [];
  const fwUp = fws.filter(f => ["online", "healthy"].includes(String(f.status || "").toLowerCase())).length;
  const fwDown = Math.max(0, fws.length - fwUp);

  return [
    {
      id: "AwsVpc", label: "Amazon VPC & Networking", page: "Networking", count: netTotal, color: "#0284c7",
      pill: "pill-vcn", summary: netParts.join(" · ") || "No VPC resources synced",
      statusBadges: [
        { text: `${vpcs.length} VPC(s)`, cls: "pill-vcn" },
        { text: `${subnets.length} Subnet(s)`, cls: "pill-subnet" },
        { text: `${gws.length + eps.length} GW/EP`, cls: "pill-gw" }
      ]
    },
    {
      id: "AwsInstances", label: "EC2 Compute Instances", page: "Instances", count: insts.length, color: "#7c3aed",
      pill: "pill-rt", summary: insts.length ? `${instRun} Running · ${instStop} Stopped${instWarn ? ` · ${instWarn} Pending` : ""}` : "No EC2 instances synced",
      statusBadges: [
        { text: `${instRun} Running`, cls: "status-pill status-enabled" },
        { text: `${instStop} Stopped`, cls: "status-pill status-error" },
        ...(instWarn ? [{ text: `${instWarn} Pending`, cls: "status-pill status-warning" }] : [])
      ]
    },
    {
      id: "AwsSubnets", label: "VPC Subnets", page: "Networking", count: subnets.length, color: "#059669",
      pill: "pill-subnet", summary: subnets.length ? `${pubSubnets} Public · ${privSubnets} Private` : "No subnets synced",
      statusBadges: [
        { text: `${pubSubnets} Public`, cls: "status-pill status-enabled" },
        { text: `${privSubnets} Private`, cls: "color-pill pill-neutral" }
      ]
    },
    {
      id: "AwsSecurity", label: "Security Groups & NACLs", page: "Networking", count: secTotal, color: "#e11d48",
      pill: "pill-nsg", summary: `${sgs.length} Security Group(s) · ${nacls.length} Network ACL(s)`,
      statusBadges: [
        { text: `${sgs.length} SG`, cls: "color-pill pill-nsg" },
        { text: `${nacls.length} NACL`, cls: "color-pill pill-sec" }
      ]
    },
    {
      id: "AwsGateways", label: "Gateways & VPC Endpoints", page: "Networking", count: gwEpTotal, color: "#0d9488",
      pill: "pill-gw", summary: `${gws.length} Gateway/Peering · ${eps.length} VPC Endpoint(s)`,
      statusBadges: [
        { text: `${gws.length} GW`, cls: "color-pill pill-gw" },
        { text: `${eps.length} Endpoint`, cls: "color-pill pill-vcn" }
      ]
    },
    {
      id: "AwsComputeExtras", label: "Templates, ASGs, Hosts & AMIs", page: "Instances", count: compExtrasTotal, color: "#d97706",
      pill: "pill-sec", summary: `${lts.length} LT · ${asgs.length} ASG · ${amis.length} AMI · ${kps.length} Key Pair`,
      statusBadges: [
        { text: `${lts.length} LT`, cls: "color-pill pill-rt" },
        { text: `${asgs.length} ASG`, cls: "color-pill pill-vcn" },
        { text: `${amis.length} AMI`, cls: "color-pill pill-subnet" }
      ]
    },
    {
      id: "SNMP", label: "SNMP Monitor", page: "SNMP", count: snmpTargets.length, color: "#16a34a",
      pill: "pill-comp", summary: `${snmpHealthy} Healthy · ${snmpWarn} Warning · ${snmpCrit} Critical/Down`,
      statusBadges: [
        { text: `${snmpHealthy} Healthy`, cls: "status-pill status-enabled" },
        { text: `${snmpWarn} Warning`, cls: "status-pill status-warning" },
        { text: `${snmpCrit} Down`, cls: "status-pill status-error" }
      ]
    },
    {
      id: "Firewalls", label: "Firewalls", page: "Firewalls", count: fws.length, color: "#ea580c",
      pill: "pill-gw", summary: fws.length ? `${fwUp} Live · ${fwDown} Down` : "No firewalls onboarded",
      statusBadges: [
        { text: `${fwUp} Live`, cls: "status-pill status-enabled" },
        { text: `${fwDown} Down`, cls: "status-pill status-error" }
      ]
    }
  ];
}

function renderAwsDashDetailHtml(item) {
  if (!item) return `<div class="empty-state">No active resources synced yet.</div>`;
  const badgesHtml = (item.statusBadges || []).map(b => `<span class="${b.cls.includes("status-pill") ? b.cls : `color-pill ${b.cls}`}">${escapeHtml(b.text)}</span>`).join("");

  let bodyHtml = "";
  if (item.id === "AwsVpc") {
    const vpcs = awsVpcData.vpcs || [];
    const subnets = awsVpcData.subnets || [];
    const rts = awsVpcData.route_tables || [];
    const sgs = awsVpcData.security_groups || [];
    const nacls = awsVpcData.network_acls || [];
    const gws = awsVpcData.gateways || [];
    const eps = awsVpcData.endpoints || [];
    bodyHtml = vpcs.length ? vpcs.map(v => {
      const k = `${v.account_id}::${v.region}::${v.vpc_id}`;
      const isOpen = awsDashExpandedVpcs.has(k);
      const match = x => x.vpc_id === v.vpc_id && x.region === v.region && x.account_id === v.account_id;
      const vSubs = subnets.filter(match);
      const vRts = rts.filter(match);
      const vSgs = sgs.filter(match);
      const vNacls = nacls.filter(match);
      const vGws = gws.filter(match);
      const vEps = eps.filter(match);
      const inner = isOpen ? `
        <div style="padding:8px 10px;border-top:1px solid var(--border-color);background:var(--bg-surface);display:flex;flex-direction:column;gap:6px;">
          <div style="display:flex;flex-wrap:wrap;gap:6px;">
            <span class="color-pill pill-subnet">Subnets: ${vSubs.length}</span>
            <span class="color-pill pill-rt">Route Tables: ${vRts.length}</span>
            <span class="color-pill pill-nsg">Security Groups: ${vSgs.length}</span>
            <span class="color-pill pill-sec">Network ACLs: ${vNacls.length}</span>
            <span class="color-pill pill-gw">Gateways: ${vGws.length}</span>
            <span class="color-pill pill-vcn">Endpoints: ${vEps.length}</span>
          </div>
          ${vSubs.length ? `<div style="font-size:12.5px;color:var(--text-primary);"><strong>Subnets:</strong> ${vSubs.map(s => `${escapeHtml(s.display_name)} (${escapeHtml(s.cidr_block)} · ${escapeHtml(s.subnet_access)})`).join(", ")}</div>` : ""}
          ${vGws.length ? `<div style="font-size:12.5px;color:var(--text-primary);"><strong>Gateways:</strong> ${vGws.map(g => `${escapeHtml(g.display_name)} [${escapeHtml(g.gateway_type)}]`).join(", ")}</div>` : ""}
        </div>
      ` : "";
      return `
        <div style="border:1px solid var(--border-color);border-radius:8px;overflow:hidden;background:var(--bg-subtle);">
          <div style="display:flex;align-items:center;justify-content:space-between;padding:7px 10px;cursor:pointer;" onclick="toggleAwsDashVpc('${escapeAttr(k)}')">
            <div style="display:flex;align-items:center;gap:6px;">
              <span style="font-size:12px;color:var(--text-muted);">${isOpen ? "▼" : "▶"}</span>
              <span style="font-size:13.5px;color:var(--text-primary);">${escapeHtml(v.display_name)}</span>
              <span class="color-pill pill-vcn">${escapeHtml((v.cidr_blocks || [v.cidr_block]).filter(Boolean).join(", ") || "-")}</span>
              <span class="color-pill pill-neutral">${escapeHtml(v.region)}</span>
            </div>
            <span class="color-pill pill-neutral">${vSubs.length} Sub · ${vSgs.length} SG · ${vGws.length} GW</span>
          </div>
          ${inner}
        </div>
      `;
    }).join("") : `<div style="font-size:13px;color:var(--text-muted);">No VPCs synced yet.</div>`;
  } else if (item.id === "AwsInstances") {
    const insts = awsComputeData.instances || [];
    bodyHtml = insts.length ? `
      <div class="table-wrap"><table>
        <thead><tr><th>Instance</th><th>Type</th><th>Private IP</th><th>Public IP</th><th>AZ</th><th>CPU</th><th>State</th></tr></thead>
        <tbody>
          ${insts.map(i => `<tr><td>${escapeHtml(i.display_name)} <span class="field-hint">(${escapeHtml(i.instance_id)})</span></td><td><span class="color-pill pill-rt">${escapeHtml(i.instance_type)}</span></td><td>${escapeHtml(i.private_ip)}</td><td>${escapeHtml(i.public_ip || "-")}</td><td>${escapeHtml(i.availability_zone)}</td><td>${i.cpu_percent !== null && i.cpu_percent !== undefined ? `${i.cpu_percent}%` : "-"}</td><td>${awsStatePill(i.state)}</td></tr>`).join("")}
        </tbody>
      </table></div>
    ` : `<div style="font-size:13px;color:var(--text-muted);">No EC2 instances synced yet.</div>`;
  } else if (item.id === "AwsSubnets") {
    const subs = awsVpcData.subnets || [];
    bodyHtml = subs.length ? `
      <div class="table-wrap"><table>
        <thead><tr><th>Subnet</th><th>VPC</th><th>CIDR</th><th>Access</th><th>AZ</th><th>Available IPs</th></tr></thead>
        <tbody>
          ${subs.map(s => `<tr><td>${escapeHtml(s.display_name)}</td><td>${escapeHtml(s.vpc_name)}</td><td><span class="color-pill pill-subnet">${escapeHtml(s.cidr_block)}</span></td><td><span class="status-pill ${s.subnet_access === "Public" ? "status-enabled" : "status-disabled"}">${escapeHtml(s.subnet_access)}</span></td><td>${escapeHtml(s.availability_zone)}</td><td>${s.available_ip_count}</td></tr>`).join("")}
        </tbody>
      </table></div>
    ` : `<div style="font-size:13px;color:var(--text-muted);">No subnets synced yet.</div>`;
  } else if (item.id === "AwsSecurity") {
    const sgs = awsVpcData.security_groups || [];
    const nacls = awsVpcData.network_acls || [];
    bodyHtml = (sgs.length || nacls.length) ? `
      <div class="table-wrap"><table>
        <thead><tr><th>Resource</th><th>Type</th><th>VPC</th><th>Rules (In / Out)</th><th>Region</th></tr></thead>
        <tbody>
          ${sgs.map(g => `<tr><td>${escapeHtml(g.display_name)} (${escapeHtml(g.group_id)})</td><td><span class="color-pill pill-nsg">Security Group</span></td><td>${escapeHtml(g.vpc_name)}</td><td>${(g.inbound_rules || []).length} / ${(g.outbound_rules || []).length}</td><td>${escapeHtml(g.region)}</td></tr>`).join("")}
          ${nacls.map(n => `<tr><td>${escapeHtml(n.display_name)} (${escapeHtml(n.network_acl_id)})</td><td><span class="color-pill pill-sec">Network ACL</span></td><td>${escapeHtml(n.vpc_name)}</td><td>${(n.inbound_rules || []).length} / ${(n.outbound_rules || []).length}</td><td>${escapeHtml(n.region)}</td></tr>`).join("")}
        </tbody>
      </table></div>
    ` : `<div style="font-size:13px;color:var(--text-muted);">No Security Groups or NACLs synced yet.</div>`;
  } else if (item.id === "AwsGateways") {
    const gws = awsVpcData.gateways || [];
    const eps = awsVpcData.endpoints || [];
    bodyHtml = (gws.length || eps.length) ? `
      <div class="table-wrap"><table>
        <thead><tr><th>Resource</th><th>Type</th><th>VPC</th><th>Details</th><th>State</th></tr></thead>
        <tbody>
          ${gws.map(g => `<tr><td>${escapeHtml(g.display_name)}</td><td><span class="color-pill pill-gw">${escapeHtml(g.gateway_type)}</span></td><td>${escapeHtml(g.vpc_name)}</td><td>${escapeHtml(g.details || "-")}</td><td>${awsStatePill(g.state)}</td></tr>`).join("")}
          ${eps.map(e => `<tr><td>${escapeHtml(e.display_name)}</td><td><span class="color-pill pill-vcn">VPC Endpoint (${escapeHtml(e.endpoint_type)})</span></td><td>${escapeHtml(e.vpc_name)}</td><td>${escapeHtml(e.service_name)}</td><td>${awsStatePill(e.state)}</td></tr>`).join("")}
        </tbody>
      </table></div>
    ` : `<div style="font-size:13px;color:var(--text-muted);">No Gateways or VPC Endpoints synced yet.</div>`;
  } else if (item.id === "AwsComputeExtras") {
    const rows = [
      { k: "Launch Templates", v: (awsComputeData.launch_templates || []).length },
      { k: "Auto Scaling Groups", v: (awsComputeData.auto_scaling_groups || []).length },
      { k: "Dedicated Hosts", v: (awsComputeData.dedicated_hosts || []).length },
      { k: "Capacity Reservations", v: (awsComputeData.capacity_reservations || []).length },
      { k: "Placement Groups", v: (awsComputeData.placement_groups || []).length },
      { k: "Owned AMIs", v: (awsComputeData.amis || []).length },
      { k: "EC2 Key Pairs", v: (awsComputeData.key_pairs || []).length }
    ];
    bodyHtml = `<div class="line-kv-list">${rows.map(r => `<div class="line-kv-row"><span class="line-kv-label">${escapeHtml(r.k)}</span><span class="line-kv-val">${r.v} item(s)</span></div>`).join("")}</div>`;
  } else if (item.id === "SNMP") {
    const tgts = (typeof snmpData !== "undefined" && snmpData.targets) ? snmpData.targets : [];
    bodyHtml = tgts.length ? `
      <div class="table-wrap"><table>
        <thead><tr><th>Endpoint</th><th>IP : Port</th><th>OS</th><th>CPU / RAM</th><th>Status</th></tr></thead>
        <tbody>${tgts.map(t => `<tr><td>${escapeHtml(t.name || t.host)}</td><td>${escapeHtml(t.host)}:${t.port || 161}</td><td>${escapeHtml(t.os_type || "-")}</td><td>${t.cpu_percent ?? 0}% / ${t.memory_percent ?? 0}%</td><td>${snmpStatusPill(t.status)}</td></tr>`).join("")}</tbody>
      </table></div>
    ` : `<div style="font-size:13px;color:var(--text-muted);">No SNMP endpoints configured.</div>`;
  } else if (item.id === "Firewalls") {
    const fws = (typeof fwDevices !== "undefined" ? fwDevices : []) || [];
    bodyHtml = fws.length ? `
      <div class="table-wrap"><table>
        <thead><tr><th>Firewall</th><th>Host / IP</th><th>Vendor</th><th>Status</th></tr></thead>
        <tbody>${fws.map(f => `<tr><td>${escapeHtml(f.name || f.host || "-")}</td><td>${escapeHtml(f.host || "-")}</td><td>${escapeHtml(f.vendor || "FortiGate")}</td><td>${awsStatePill(f.status || "-")}</td></tr>`).join("")}</tbody>
      </table></div>
    ` : `<div style="font-size:13px;color:var(--text-muted);">No firewalls onboarded yet.</div>`;
  }

  return `
    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
      <span style="font-size:15.5px;color:${item.color};">${escapeHtml(item.label)}</span>
      <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
        ${badgesHtml}
        <button type="button" class="btn-secondary" style="padding:3px 9px;font-size:12.5px;" onclick="dashOpenPage('${escapeAttr(item.page)}')">Open Module →</button>
      </div>
    </div>
    <div style="display:flex;flex-direction:column;gap:8px;">${bodyHtml}</div>
  `;
}

function awsDashRotatorHover(idx) {
  awsDashHoveredIdx = idx;
  const item = awsDashRotatorItems[idx];
  if (!item) return;
  document.querySelectorAll(".aws-dash-rotator-seg").forEach(el => el.classList.toggle("active", Number(el.getAttribute("data-idx")) === idx));
  document.querySelectorAll(".aws-dash-legend-row").forEach((el, i) => el.classList.toggle("active", i === idx));
  const orbit = document.getElementById("awsDashRotatorOrbit");
  if (orbit && item.midDeg !== undefined) {
    orbit.style.transform = `rotate(${item.midDeg}deg)`;
  }
  const orbitDot = document.getElementById("awsDashRotatorOrbitDot");
  if (orbitDot) orbitDot.setAttribute("fill", item.color);
  const cVal = document.getElementById("awsDashRotCenterVal");
  const cLbl = document.getElementById("awsDashRotCenterLbl");
  const cSub = document.getElementById("awsDashRotCenterSub");
  if (cVal) { cVal.textContent = String(item.count); cVal.style.color = item.color; }
  if (cLbl) cLbl.textContent = item.label;
  if (cSub) cSub.textContent = `${item.pct}% of resources`;
  const detailBox = document.getElementById("awsDashRotDetailBox");
  if (detailBox) detailBox.innerHTML = renderAwsDashDetailHtml(item);
}

function awsDashRotatorLeave() {
  awsDashHoveredIdx = -1;
  document.querySelectorAll(".aws-dash-rotator-seg").forEach(el => el.classList.toggle("active", Number(el.getAttribute("data-idx")) === awsDashPinnedIdx));
  document.querySelectorAll(".aws-dash-legend-row").forEach((el, i) => el.classList.toggle("active", i === awsDashPinnedIdx));
  if (awsDashPinnedIdx >= 0 && awsDashRotatorItems[awsDashPinnedIdx]) {
    awsDashRotatorHover(awsDashPinnedIdx);
    return;
  }
  const cVal = document.getElementById("awsDashRotCenterVal");
  const cLbl = document.getElementById("awsDashRotCenterLbl");
  const cSub = document.getElementById("awsDashRotCenterSub");
  if (cVal) { cVal.textContent = "-"; cVal.style.color = "var(--text-muted)"; }
  if (cLbl) cLbl.textContent = "Select Resource";
  if (cSub) cSub.textContent = "Click Breakdown row";
  const detailBox = document.getElementById("awsDashRotDetailBox");
  if (detailBox) detailBox.innerHTML = `<div class="empty-state" style="padding:28px 14px;">Click or hover any category in <strong>Dynamic Resource Breakdown &amp; Live Inspector</strong> to view live AWS details and rotate the chart.</div>`;
}

function renderAwsDashboard(container, stageClass) {
  const s = awsVpcData.summary || {};
  const cs = awsComputeData.summary || {};
  const vpcs = awsVpcData.vpcs || [];
  const subnets = awsVpcData.subnets || [];
  const ec2Insts = awsComputeData.instances || [];
  const ec2Run = ec2Insts.filter(i => String(i.state || "").toLowerCase() === "running").length;
  const ec2Stopped = ec2Insts.filter(i => ["stopped", "terminated", "shutting-down"].includes(String(i.state || "").toLowerCase())).length;
  const pubSubnets = subnets.filter(x => x.subnet_access === "Public").length;
  const privSubnets = subnets.length - pubSubnets;
  const syncInfo = awsVpcData.sync_info || {};

  const items = buildAwsDashboardInventory();
  const total = items.reduce((a, b) => a + b.count, 0);
  if (awsDashPinnedIdx >= items.length) awsDashPinnedIdx = -1;

  let startDeg = -90;
  const cx = 130, cy = 130, r = 84;
  const circ = 2 * Math.PI * r;
  awsDashRotatorItems = items.map(it => {
    const frac = total > 0 ? it.count / total : 0;
    const pct = Math.round(frac * 1000) / 10;
    const sweepDeg = frac * 360;
    const midDeg = startDeg + sweepDeg / 2;
    const dashLen = Math.max(10, frac * circ - 3);
    const rotDeg = startDeg;
    startDeg += sweepDeg;
    return { ...it, pct, dashLen, rotDeg, midDeg };
  });

  const segsSvg = awsDashRotatorItems.map((it, idx) => it.count > 0 ? `
    <g transform="rotate(${it.rotDeg} ${cx} ${cy})">
      <circle class="dash-rotator-seg aws-dash-rotator-seg ${idx === awsDashPinnedIdx ? "active" : ""}" data-idx="${idx}" cx="${cx}" cy="${cy}" r="${r}" fill="none"
        stroke="${it.color}" stroke-width="26"
        stroke-dasharray="${it.dashLen} ${circ}"
        onmouseenter="selectAwsDashCategory(${idx})"
        onclick="selectAwsDashCategory(${idx})" />
    </g>
  ` : "").join("");

  const legendHtml = awsDashRotatorItems.map((it, idx) => `
    <div class="dash-legend-row aws-dash-legend-row ${idx === awsDashPinnedIdx ? "active" : ""}" onmouseenter="selectAwsDashCategory(${idx})" onclick="selectAwsDashCategory(${idx})">
      <div style="display:flex;align-items:center;gap:9px;min-width:0;">
        <span style="width:11px;height:11px;border-radius:50%;background:${it.color};flex-shrink:0;"></span>
        <div style="min-width:0;">
          <div style="font-size:14px;color:var(--text-primary);">${escapeHtml(it.label)}</div>
          <div style="font-size:12.5px;color:var(--text-muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(it.summary)}</div>
        </div>
      </div>
      <div style="display:flex;align-items:center;gap:6px;flex-shrink:0;">
        <span class="color-pill ${it.pill}">${it.count}</span>
        <span style="font-size:12.5px;color:var(--text-muted);width:42px;text-align:right;">${it.pct}%</span>
      </div>
    </div>
  `).join("");

  const activeItem = awsDashPinnedIdx >= 0 ? awsDashRotatorItems[awsDashPinnedIdx] : null;
  const defaultDetail = activeItem
    ? renderAwsDashDetailHtml(activeItem)
    : `<div class="empty-state" style="padding:28px 14px;">Click or hover any category in <strong>Dynamic Resource Breakdown &amp; Live Inspector</strong> to view live AWS details and rotate the chart.</div>`;

  const snmpTgts = (typeof snmpData !== "undefined" && snmpData.targets) ? snmpData.targets : [];
  const snmpLive = snmpTgts.filter(t => t.status === "Healthy").length;
  const snmpWarn = snmpTgts.filter(t => t.status === "Warning").length;
  const snmpCrit = snmpTgts.filter(t => t.status === "Critical" || t.status === "Down").length;
  const fws = (typeof fwDevices !== "undefined" ? fwDevices : []) || [];
  const fwOnline = fws.filter(f => ["online", "healthy"].includes(String(f.status || "").toLowerCase())).length;
  const fwCrit = Math.max(0, fws.length - fwOnline);

  const anySyncing = awsIsSyncing || awsCompIsSyncing;
  const emptyNotice = awsAccounts.length === 0
    ? `<div class="empty-state">No AWS account configured yet. Click <strong>+ Add AWS Account</strong> or the AWS card above to authenticate and sync live Amazon VPC &amp; EC2 resources.</div>`
    : (total === 0
      ? `<div class="empty-state">AWS Account authenticated. Click <strong>Sync AWS Now</strong> to fetch live VPC and EC2 Compute resources from AWS.</div>`
      : "");

  container.innerHTML = `
    <div class="${stageClass} line-stack">
      <div class="sync-bar">
        <div class="sync-meta">
          <span class="sync-chip"><span class="dot-indicator" style="background:#ff9900;"></span>Cloud Context: Amazon Web Services (VPC &amp; EC2)</span>
          <span class="sync-chip"><span class="dot-indicator" style="background:#10b981;"></span>Last Sync: ${escapeHtml(formatUtc(syncInfo.last_sync_at || awsComputeData.sync_info?.last_sync_at))}</span>
          <span class="sync-chip">Accounts: ${awsAccounts.length} (${awsAccounts.filter(a => a.enabled).length} enabled)</span>
        </div>
        <div class="sync-controls">
          <button type="button" class="btn-secondary" onclick="openAwsModal()">+ Add AWS Account</button>
          <button type="button" class="btn-primary" onclick="syncAwsAllNow()" ${anySyncing ? "disabled" : ""}>${anySyncing ? "Syncing AWS..." : "Sync AWS Now"}</button>
        </div>
      </div>

      <div class="fw-kpi-grid" style="grid-template-columns:repeat(auto-fit, minmax(265px, 1fr));gap:12px;">
        <div class="fw-kpi-card" style="padding:14px 16px;align-items:center;gap:12px;">
          ${renderDashMiniRotator(total, 0, 0, "#0284c7", total, "total")}
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label" style="font-size:13.5px;">Total Live Resources</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;margin-top:2px;">
              <span class="lb-kpi-value" style="font-size:21px;">${total}</span>
              <span class="color-pill pill-vcn">${awsDashRotatorItems.length} Modules</span>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card" style="padding:14px 16px;align-items:center;gap:12px;" onclick="dashOpenPage('Networking')">
          ${renderDashMiniRotator(vpcs.length, 0, 0, "#0284c7", vpcs.length, "network")}
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label" style="font-size:13.5px;">Amazon VPCs</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;margin-top:2px;">
              <span class="lb-kpi-value" style="font-size:21px;">${vpcs.length}</span>
              <span class="color-pill pill-vcn">${subnets.length} Sub · ${gwsLenSafe()} GW</span>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card" style="padding:14px 16px;align-items:center;gap:12px;" onclick="dashOpenPage('Instances')">
          ${renderDashMiniRotator(ec2Run, 0, ec2Stopped, "#16a34a", ec2Insts.length, "compute")}
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label" style="font-size:13.5px;">EC2 Compute Instances</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;margin-top:2px;">
              <span class="lb-kpi-value" style="font-size:21px;">${ec2Insts.length}</span>
              <div style="display:flex;gap:4px;flex-wrap:wrap;"><span class="status-pill status-enabled">${ec2Run} Running</span><span class="status-pill status-error">${ec2Stopped} Stopped</span></div>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card" style="padding:14px 16px;align-items:center;gap:12px;" onclick="dashOpenPage('Networking')">
          ${renderDashMiniRotator(subnets.length, 0, 0, "#059669", subnets.length, "network")}
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label" style="font-size:13.5px;">VPC Subnets</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;margin-top:2px;">
              <span class="lb-kpi-value" style="font-size:21px;">${subnets.length}</span>
              <span class="color-pill pill-subnet">${pubSubnets} Pub · ${privSubnets} Priv</span>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card" style="padding:14px 16px;align-items:center;gap:12px;" onclick="dashOpenPage('Networking')">
          ${renderDashMiniRotator((s.security_groups || 0) + (s.network_acls || 0), 0, 0, "#e11d48", (s.security_groups || 0) + (s.network_acls || 0), "ipsec")}
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label" style="font-size:13.5px;">Security Groups &amp; NACLs</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;margin-top:2px;">
              <span class="lb-kpi-value" style="font-size:21px;">${(s.security_groups || 0) + (s.network_acls || 0)}</span>
              <span class="color-pill pill-nsg">${s.security_groups || 0} SG · ${s.network_acls || 0} NACL</span>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card" style="padding:14px 16px;align-items:center;gap:12px;" onclick="dashOpenPage('Instances')">
          ${renderDashMiniRotator((cs.launch_templates || 0) + (cs.auto_scaling_groups || 0), 0, 0, "#8b5cf6", (cs.launch_templates || 0) + (cs.auto_scaling_groups || 0), "fastconnect")}
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label" style="font-size:13.5px;">Launch Templates &amp; ASGs</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;margin-top:2px;">
              <span class="lb-kpi-value" style="font-size:21px;">${(cs.launch_templates || 0) + (cs.auto_scaling_groups || 0)}</span>
              <span class="color-pill pill-rt">${cs.launch_templates || 0} LT · ${cs.auto_scaling_groups || 0} ASG</span>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card" style="padding:14px 16px;align-items:center;gap:12px;" onclick="dashOpenPage('SNMP')">
          ${renderDashMiniRotator(snmpLive, snmpWarn, snmpCrit, "#16a34a", snmpTgts.length, "snmp")}
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label" style="font-size:13.5px;">SNMP Endpoints</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;margin-top:2px;">
              <span class="lb-kpi-value" style="font-size:21px;">${snmpTgts.length}</span>
              <div style="display:flex;gap:4px;flex-wrap:wrap;"><span class="status-pill status-enabled">${snmpLive} Live</span>${snmpWarn ? `<span class="status-pill status-warning">${snmpWarn} Warn</span>` : ""}<span class="status-pill status-error">${snmpCrit} Down</span></div>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card" style="padding:14px 16px;align-items:center;gap:12px;" onclick="dashOpenPage('Firewalls')">
          ${renderDashMiniRotator(fwOnline, 0, fwCrit, "#ea580c", fws.length, "firewall")}
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label" style="font-size:13.5px;">Firewalls</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;margin-top:2px;">
              <span class="lb-kpi-value" style="font-size:21px;">${fws.length}</span>
              <div style="display:flex;gap:4px;flex-wrap:wrap;"><span class="status-pill status-enabled">${fwOnline} Live</span><span class="status-pill status-error">${fwCrit} Down</span></div>
            </div>
          </div>
        </div>
      </div>

      ${emptyNotice}

      <div class="dash-rotator-layout" onmouseleave="clearAwsDashRotatorPreview()">
        <div class="dash-rotator-card">
          <div style="font-size:15px;color:var(--text-primary);margin-bottom:8px;">Live Resource Distribution Rotator (AWS)</div>
          <div class="dash-rotator-svg-wrap">
            <svg width="260" height="260" viewBox="0 0 260 260">
              <circle cx="130" cy="130" r="84" fill="none" stroke="var(--bg-subtle)" stroke-width="26" />
              <g class="dash-rotator-orbit" id="awsDashRotatorOrbit" style="${activeItem ? `display:block;transform:rotate(${activeItem.midDeg}deg);` : "display:none;"}">
                <circle cx="130" cy="130" r="110" fill="none" stroke="var(--border-color)" stroke-width="1.5" stroke-dasharray="6 6" />
                <circle id="awsDashRotatorOrbitDot" cx="240" cy="130" r="5" fill="${activeItem ? activeItem.color : "#94a3b8"}" />
              </g>
              <g id="awsDashRotSegGroup" style="${activeItem ? "display:block;" : "display:none;"}">
                ${segsSvg}
              </g>
            </svg>
            <div class="dash-rotator-center">
              <div id="awsDashRotCenterVal" style="font-size:28px;color:${activeItem ? activeItem.color : "var(--text-muted)"};line-height:1.1;">${activeItem ? activeItem.count : "-"}</div>
              <div id="awsDashRotCenterLbl" style="font-size:13px;color:var(--text-primary);margin-top:2px;">${activeItem ? escapeHtml(activeItem.label) : "Select Resource"}</div>
              <div id="awsDashRotCenterSub" style="font-size:11.5px;color:var(--text-muted);">${activeItem ? `${activeItem.pct}% of resources` : "Click Breakdown row"}</div>
            </div>
          </div>
          <div style="font-size:12px;color:var(--text-muted);margin-top:8px;">Move cursor over any category in Dynamic Resource Breakdown to view</div>
        </div>

        <div class="fw-panel-card" style="margin-bottom:0;display:flex;flex-direction:column;gap:12px;">
          <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">
            <div style="font-size:15.5px;color:var(--text-primary);">Dynamic Resource Breakdown &amp; Live Inspector</div>
            <span class="sync-chip"><span class="dot-indicator" style="background:#10b981;"></span>Live Dynamic View</span>
          </div>
          <div style="display:flex;flex-direction:column;gap:12px;">
            <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(215px, 1fr));gap:8px;">
              ${legendHtml || `<div class="empty-state">No active resources found.</div>`}
            </div>
            <div id="awsDashRotDetailBox" class="fw-subcard" style="padding:12px 14px;overflow-x:auto;">
              ${defaultDetail}
            </div>
          </div>
        </div>
      </div>
    </div>
  `;

  function gwsLenSafe() {
    return (awsVpcData.gateways || []).length;
  }
}

// ==================== AWS VPC & NETWORKING MODULE ====================

function renderAwsNetworking(container, stageClass) {
  const syncInfo = awsVpcData.sync_info || {};
  const errorHtml = awsApiError
    ? `<div class="alert-error"><span>${escapeHtml(awsApiError)}</span></div>`
    : (syncInfo.last_error ? `<div class="alert-error"><span>Sync warning: ${escapeHtml(syncInfo.last_error)}</span></div>` : "");

  container.innerHTML = `
    <div class="${stageClass}" style="display:flex;flex-direction:column;flex:1;min-height:0;">
      ${errorHtml}
      <div class="sync-bar">
        <div class="sync-meta">
          <span class="sync-chip">
            <span class="dot-indicator" style="background-color:#ff9900;"></span>
            AWS Amazon VPC
          </span>
          <span class="sync-chip">
            <span class="dot-indicator" style="background-color:#10b981;"></span>
            Last Sync: ${escapeHtml(formatUtc(syncInfo.last_sync_at))}
          </span>
          <span class="sync-chip">
            <span class="dot-indicator" style="background-color:var(--vcn-accent);"></span>
            Auto-Sync: Every ${escapeHtml(String(syncInfo.sync_interval_minutes || 60))} mins
          </span>
          ${syncInfo.next_sync_at ? `<span class="sync-chip">Next Sync: ${escapeHtml(formatUtc(syncInfo.next_sync_at))}</span>` : ""}
        </div>
        <div class="sync-controls" id="awsSyncControlsBar"></div>
      </div>
      <div class="net-tabs" id="awsNetTabsBar"></div>
      <div class="tab-toolbar" id="awsTabFilterToolbar"></div>
      <div id="awsNetTabBody" style="flex:1;display:flex;flex-direction:column;"></div>
    </div>
  `;

  renderAwsNetworkingControlsAndBody(false);
}

function getAwsScopedVpcs() {
  return (awsVpcData.vpcs || []).filter(v => {
    if (awsAccountFilter !== "ALL" && v.account_db_id !== awsAccountFilter) return false;
    if (awsRegionFilter !== "ALL" && v.region !== awsRegionFilter) return false;
    return true;
  });
}

function filterAwsResourceList(items, extraFn) {
  const q = awsSearchFilter.trim().toLowerCase();
  return (items || []).filter(item => {
    if (awsAccountFilter !== "ALL" && item.account_db_id !== awsAccountFilter) return false;
    if (awsRegionFilter !== "ALL" && item.region !== awsRegionFilter) return false;
    if (awsVpcFilter !== "ALL" && item.vpc_id !== awsVpcFilter && item.id !== awsVpcFilter) return false;
    if (!q) return true;
    const txt = [
      item.display_name,
      item.id,
      item.vpc_id,
      item.vpc_name,
      item.cidr_block,
      item.region,
      item.account_id,
      item.account_label,
      extraFn ? extraFn(item) : ""
    ].join(" ").toLowerCase();
    return txt.includes(q);
  });
}

function groupAwsItemsByVpc(items) {
  const vpcMap = new Map();
  (awsVpcData.vpcs || []).forEach(v => vpcMap.set(`${v.account_id}::${v.region}::${v.vpc_id}`, v));

  const groups = new Map();
  items.forEach(item => {
    const vpcKey = item.vpc_id
      ? `${item.account_id || ""}::${item.region || ""}::${item.vpc_id}`
      : `${item.account_id || ""}::${item.region || ""}::__unattached__`;
    if (!groups.has(vpcKey)) {
      const meta = vpcMap.get(vpcKey);
      groups.set(vpcKey, {
        key: `${activeAwsNetTab}::${vpcKey}`,
        vpcId: item.vpc_id || "-",
        vpcName: meta ? meta.display_name : (item.vpc_name || "Account / Region Level"),
        cidr: meta ? (meta.cidr_blocks || [meta.cidr_block]).filter(Boolean).join(", ") : "",
        account: meta ? (meta.account_label || meta.account_id) : (item.account_label || item.account_id),
        region: meta ? meta.region : item.region,
        items: []
      });
    }
    groups.get(vpcKey).items.push(item);
  });
  return Array.from(groups.values());
}

function renderAwsGatewayPillsHtml() {
  const types = ["ALL", "Internet Gateway", "NAT Gateway", "Egress-Only IGW", "Transit Gateway", "VPC Peering", "Virtual Private Gateway"];
  return types.map(t => `
    <button type="button" class="gw-pill ${awsGatewayTypeFilter === t ? "active" : ""}" onclick="awsGatewayTypeFilter='${t}'; renderAwsNetworkingControlsAndBody(false);">
      ${t === "ALL" ? "All Types" : escapeHtml(t)}
    </button>
  `).join("");
}

function renderAwsNetworkingControlsAndBody(animateBody) {
  const summary = awsVpcData.summary || {};

  const controlsEl = document.getElementById("awsSyncControlsBar");
  if (controlsEl) {
    const acctOpts = [
      { value: "ALL", label: "All AWS Accounts", color: "#64748b" },
      ...awsAccounts.map(a => ({ value: a.id, label: `${a.account_label || a.account_name || a.account_id} (${a.account_id || ""})`, color: "#ff9900" }))
    ];
    const allRegions = Array.from(new Set([
      ...(awsVpcData.vpcs || []).map(x => x.region),
      ...(awsVpcData.subnets || []).map(x => x.region),
      ...(awsVpcData.gateways || []).map(x => x.region)
    ].filter(Boolean))).sort();
    const regOpts = [
      { value: "ALL", label: "All Regions", color: "#64748b" },
      ...allRegions.map(r => ({ value: r, label: r, color: "#0ea5e9" }))
    ];

    controlsEl.innerHTML = `
      ${buildAwsGraphicDropdown("awsAcct", "account", awsAccountFilter, acctOpts, "#ff9900")}
      ${buildAwsGraphicDropdown("awsReg", "region", awsRegionFilter, regOpts, "#0ea5e9")}
      <input type="text" class="filter-input" id="awsNetSearchBox" placeholder="Search VPC, subnet, CIDR, SG..." value="${escapeHtml(awsSearchFilter)}" oninput="awsSearchFilter=this.value; renderAwsNetworkingBodyOnly(false);" />
      <button type="button" class="btn-primary" onclick="syncAwsVpcNow()" ${awsIsSyncing ? "disabled" : ""}>
        ${awsIsSyncing ? "Syncing AWS..." : "Sync Now"}
      </button>
    `;
  }

  const tabsEl = document.getElementById("awsNetTabsBar");
  if (tabsEl) {
    const cntMap = {
      vpcs: summary.vpcs || 0,
      subnets: summary.subnets || 0,
      route_tables: summary.route_tables || 0,
      security_groups: summary.security_groups || 0,
      network_acls: summary.network_acls || 0,
      gateways: summary.gateways || 0,
      endpoints: summary.endpoints || 0
    };
    tabsEl.innerHTML = AWS_VPC_TABS.map(tab => `
      <button type="button" class="net-tab ${activeAwsNetTab === tab.id ? "active" : ""}" onclick="setAwsNetTab('${tab.id}')">
        <span>${escapeHtml(tab.label)}</span>
        <span class="tab-count">${cntMap[tab.id] ?? 0}</span>
      </button>
    `).join("");
  }

  const toolbarEl = document.getElementById("awsTabFilterToolbar");
  if (toolbarEl) {
    if (awsAccounts.length === 0) {
      toolbarEl.innerHTML = "";
    } else {
      const scopedVpcs = getAwsScopedVpcs();
      const vpcOpts = [
        { value: "ALL", label: "All VPCs", color: "#ff9900" },
        ...scopedVpcs.map(v => ({ value: v.vpc_id, label: `${v.display_name} (${v.cidr_block})`, color: "#ff9900" }))
      ];
      toolbarEl.innerHTML = `
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          ${buildAwsGraphicDropdown("awsVpcScope", "vpc", awsVpcFilter, vpcOpts, "#ff9900")}
          ${activeAwsNetTab === "gateways" ? renderAwsGatewayPillsHtml() : ""}
        </div>
        <div style="display:flex;align-items:center;gap:6px;">
          <button type="button" class="btn-secondary" onclick="expandAllAwsVisibleGroups()">Expand All</button>
          <button type="button" class="btn-secondary" onclick="collapseAllAwsGroups()">Collapse All</button>
        </div>
      `;
    }
  }

  renderAwsNetworkingBodyOnly(animateBody);
}

function renderAwsNetworkingBodyOnly(animate = false) {
  const target = document.getElementById("awsNetTabBody");
  if (!target) return;
  const animClass = animate ? "animate-stage" : "";

  if (awsAccounts.length === 0) {
    target.innerHTML = `
      <div class="empty-state ${animClass}">
        No AWS account onboarded yet.<br/>
        Click the <strong>AWS</strong> card above or go to <strong>Settings</strong> to authenticate your AWS account, then sync live Amazon VPC resources.
      </div>
    `;
    return;
  }

  let html = "";
  if (activeAwsNetTab === "vpcs") html = renderAwsVpcsView();
  else if (activeAwsNetTab === "subnets") html = renderAwsSubnetsView();
  else if (activeAwsNetTab === "route_tables") html = renderAwsRouteTablesView();
  else if (activeAwsNetTab === "security_groups") html = renderAwsSecurityGroupsView();
  else if (activeAwsNetTab === "network_acls") html = renderAwsNaclsView();
  else if (activeAwsNetTab === "gateways") html = renderAwsGatewaysView();
  else if (activeAwsNetTab === "endpoints") html = renderAwsEndpointsView();

  target.innerHTML = `<div class="${animClass}">${html}</div>`;
}

function renderAwsVpcsView() {
  const vpcs = filterAwsResourceList(awsVpcData.vpcs, v => `${(v.cidr_blocks || []).join(" ")} ${v.dhcp_options_id}`);
  if (vpcs.length === 0) {
    return `<div class="empty-state">No Amazon VPCs match the current filter. Click Sync Now to fetch from AWS.</div>`;
  }

  const cards = vpcs.map(v => {
    const groupKey = `awsvpc::${v.account_id}::${v.region}::${v.vpc_id}`;
    const isOpen = isAwsFilteredActive() || expandedAwsVpcGroups.has(groupKey);
    const cidrs = (v.cidr_blocks && v.cidr_blocks.length ? v.cidr_blocks : [v.cidr_block]).filter(Boolean);
    const ipv6Cidrs = (v.ipv6_cidr_blocks || []).filter(Boolean);

    const matchVpc = x => x.vpc_id === v.vpc_id && x.region === v.region && x.account_id === v.account_id;
    const childSubnets = (awsVpcData.subnets || []).filter(matchVpc);
    const childRts = (awsVpcData.route_tables || []).filter(matchVpc);
    const childSgs = (awsVpcData.security_groups || []).filter(matchVpc);
    const childNacls = (awsVpcData.network_acls || []).filter(matchVpc);
    const childGws = (awsVpcData.gateways || []).filter(matchVpc);
    const childEps = (awsVpcData.endpoints || []).filter(matchVpc);

    const curTab = awsVpcInnerTab[groupKey] || "details";
    const vTabBtn = (tId, label, cnt) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="setAwsVpcInnerTab('${escapeAttr(groupKey)}', '${tId}')">${label}${cnt !== null ? ` <span class="tab-count">${cnt}</span>` : ""}</button>`;

    let panelHtml = "";
    if (curTab === "details") {
      const dhcp = v.dhcp_options || {};
      const dhcpSummary = Object.keys(dhcp).length
        ? Object.entries(dhcp).map(([k, vals]) => `${k}: ${vals.join(", ")}`).join(" · ")
        : "-";
      panelHtml = `
        <div class="line-section inst-card-net">
          <div class="line-section-head">
            <span style="color:var(--vcn-accent);">Amazon VPC Details &amp; Attributes</span>
            <span class="color-pill pill-vcn">${escapeHtml(v.vpc_id)}</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>VPC Name</th>
                  <th>VPC ID</th>
                  <th>IPv4 CIDR(s)</th>
                  <th>IPv6 CIDR(s)</th>
                  <th>Default VPC</th>
                  <th>Tenancy</th>
                  <th>DNS Support / Hostnames</th>
                  <th>DHCP Options Set</th>
                  <th>Owner Account</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>${escapeHtml(v.display_name)}</td>
                  <td><code>${escapeHtml(v.vpc_id)}</code></td>
                  <td>${cidrs.map(c => `<span class="color-pill pill-vcn">${escapeHtml(c)}</span>`).join(" ")}</td>
                  <td>${ipv6Cidrs.length ? ipv6Cidrs.map(escapeHtml).join(", ") : "-"}</td>
                  <td><span class="status-pill ${v.is_default ? "status-enabled" : "status-disabled"}">${v.is_default ? "Yes" : "No"}</span></td>
                  <td>${escapeHtml(v.instance_tenancy || "default")}</td>
                  <td>Support: ${v.enable_dns_support === null ? "-" : (v.enable_dns_support ? "Enabled" : "Disabled")} · Hostnames: ${v.enable_dns_hostnames === null ? "-" : (v.enable_dns_hostnames ? "Enabled" : "Disabled")}</td>
                  <td><code>${escapeHtml(v.dhcp_options_id || "-")}</code>${dhcpSummary !== "-" ? `<div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(dhcpSummary)}</div>` : ""}</td>
                  <td>${escapeHtml(v.account_label || v.owner_id)} (${escapeHtml(v.owner_id)})</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      `;
    } else if (curTab === "subnets") {
      const rows = childSubnets.length === 0
        ? `<tr><td colspan="9">No subnets in this VPC.</td></tr>`
        : childSubnets.map(s => `
            <tr>
              <td>${escapeHtml(s.display_name)}<div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(s.subnet_id)}</div></td>
              <td><span class="color-pill pill-subnet">${escapeHtml(s.cidr_block)}</span></td>
              <td><span class="status-pill ${s.subnet_access === "Public" ? "status-enabled" : "status-disabled"}">${escapeHtml(s.subnet_access)}</span></td>
              <td>${escapeHtml(s.availability_zone)} (${escapeHtml(s.availability_zone_id)})</td>
              <td>${escapeHtml(String(s.available_ip_count))}</td>
              <td>${s.map_public_ip_on_launch ? "Yes" : "No"}</td>
              <td><span class="color-pill pill-rt">${escapeHtml(s.route_table_name)}</span>${s.route_table_is_main ? ` <span class="field-hint">(Main)</span>` : ""}</td>
              <td><span class="color-pill pill-sec">${escapeHtml(s.network_acl_name)}</span></td>
              <td><span class="status-pill status-enabled">${escapeHtml(s.state)}</span></td>
            </tr>
          `).join("");
      panelHtml = `
        <div class="line-section inst-card-image">
          <div class="line-section-head">
            <span style="color:var(--subnet-accent);">Subnets</span>
            <span class="color-pill pill-subnet">${childSubnets.length} Subnet(s)</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Subnet</th><th>IPv4 CIDR</th><th>Access</th><th>Availability Zone</th><th>Available IPs</th><th>Auto Public IP</th><th>Route Table</th><th>Network ACL</th><th>State</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </div>
      `;
    } else if (curTab === "route_tables") {
      const rtRows = [];
      childRts.forEach(rt => {
        const routes = rt.routes || [];
        if (routes.length === 0) {
          rtRows.push(`<tr><td>${escapeHtml(rt.display_name)}${rt.is_main ? ` <span class="color-pill pill-vcn">Main</span>` : ""}</td><td colspan="4">No routes</td></tr>`);
        } else {
          routes.forEach(r => {
            rtRows.push(`
              <tr>
                <td><span class="color-pill pill-rt">${escapeHtml(rt.display_name)}</span>${rt.is_main ? ` <span class="color-pill pill-vcn">Main</span>` : ""}</td>
                <td><span class="color-pill pill-vcn">${escapeHtml(r.destination)}</span></td>
                <td><span class="color-pill pill-gw">${escapeHtml(r.target)}</span> <span class="field-hint">(${escapeHtml(r.target_type)})</span></td>
                <td>${escapeHtml(r.origin)}</td>
                <td><span class="status-pill ${r.state === "active" ? "status-enabled" : "status-error"}">${escapeHtml(r.state)}</span></td>
              </tr>
            `);
          });
        }
      });
      panelHtml = `
        <div class="line-section inst-card-compute">
          <div class="line-section-head">
            <span style="color:var(--rt-accent);">Route Tables &amp; Routes</span>
            <span class="color-pill pill-rt">${childRts.length} Route Table(s)</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Route Table</th><th>Destination</th><th>Target</th><th>Origin</th><th>Status</th></tr></thead>
              <tbody>${rtRows.length ? rtRows.join("") : `<tr><td colspan="5">No route tables in this VPC.</td></tr>`}</tbody>
            </table>
          </div>
        </div>
      `;
    } else if (curTab === "security_groups") {
      panelHtml = `
        <div class="line-section inst-card-agent">
          <div class="line-section-head">
            <span style="color:var(--nsg-accent);">Security Groups (Stateful · ENI Level)</span>
            <span class="color-pill pill-nsg">${childSgs.length} Security Group(s)</span>
          </div>
          <div style="padding:10px;"><div class="sub-group-list">${renderAwsSgCardsHtml(childSgs, "vpcsg")}</div></div>
        </div>
      `;
    } else if (curTab === "network_acls") {
      panelHtml = `
        <div class="line-section inst-card-vol">
          <div class="line-section-head">
            <span style="color:var(--sec-accent);">Network ACLs (Stateless · Subnet Level)</span>
            <span class="color-pill pill-sec">${childNacls.length} Network ACL(s)</span>
          </div>
          <div style="padding:10px;"><div class="sub-group-list">${renderAwsNaclCardsHtml(childNacls, "vpcnacl")}</div></div>
        </div>
      `;
    } else if (curTab === "gateways") {
      const rows = childGws.length === 0
        ? `<tr><td colspan="5">No gateways or peering connections attached to this VPC.</td></tr>`
        : childGws.map(g => `
            <tr>
              <td>${escapeHtml(g.display_name)}<div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(g.id)}</div></td>
              <td><span class="color-pill pill-gw">${escapeHtml(g.gateway_type)}</span></td>
              <td>${escapeHtml(g.details || "-")}</td>
              <td>${escapeHtml(g.region)}</td>
              <td><span class="status-pill status-enabled">${escapeHtml(g.state)}</span></td>
            </tr>
          `).join("");
      panelHtml = `
        <div class="line-section inst-card-place">
          <div class="line-section-head">
            <span style="color:var(--gw-accent);">Gateways &amp; Peering</span>
            <span class="color-pill pill-gw">${childGws.length} Item(s)</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Name / ID</th><th>Type</th><th>Details</th><th>Region</th><th>State</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </div>
      `;
    } else if (curTab === "endpoints") {
      const rows = childEps.length === 0
        ? `<tr><td colspan="6">No VPC Endpoints in this VPC.</td></tr>`
        : childEps.map(ep => `
            <tr>
              <td>${escapeHtml(ep.display_name)}<div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(ep.vpc_endpoint_id)}</div></td>
              <td><code>${escapeHtml(ep.service_name)}</code></td>
              <td><span class="color-pill pill-vcn">${escapeHtml(ep.endpoint_type)}</span></td>
              <td>${ep.private_dns_enabled ? "Enabled" : "Disabled"}</td>
              <td>${escapeHtml((ep.subnet_names || []).join(", ") || (ep.route_table_ids || []).join(", ") || "-")}</td>
              <td><span class="status-pill status-enabled">${escapeHtml(ep.state)}</span></td>
            </tr>
          `).join("");
      panelHtml = `
        <div class="line-section inst-card-net">
          <div class="line-section-head">
            <span style="color:var(--vcn-accent);">VPC Endpoints (AWS PrivateLink / Gateway)</span>
            <span class="color-pill pill-vcn">${childEps.length} Endpoint(s)</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Endpoint</th><th>Service Name</th><th>Type</th><th>Private DNS</th><th>Subnets / Route Tables</th><th>State</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </div>
      `;
    }

    return `
      <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-aws-vpc-key="${escapeAttr(groupKey)}">
        <button type="button" class="vcn-group-header" onclick="toggleAwsVpcGroup('${escapeAttr(groupKey)}')">
          <div class="vcn-group-left">
            ${chevronSvg()}
            <span class="icon-badge icon-vcn">${vcnIconSvg()}</span>
            <div>
              <span class="vcn-group-title">${escapeHtml(v.display_name)}</span>
              <span class="field-hint" style="margin-left:8px;">(${escapeHtml(v.vpc_id)})</span>
            </div>
            <span class="color-pill pill-vcn">${cidrs.map(escapeHtml).join(", ")}</span>
            ${v.is_default ? `<span class="color-pill pill-comp">Default VPC</span>` : ""}
          </div>
          <div class="vcn-group-right">
            <span class="color-pill pill-subnet">${childSubnets.length} Subnet(s)</span>
            <span class="color-pill pill-rt">${childRts.length} RT</span>
            <span class="color-pill pill-nsg">${childSgs.length} SG</span>
            <span class="color-pill pill-sec">${childNacls.length} NACL</span>
            <span class="color-pill pill-gw">${childGws.length} GW</span>
            <span class="color-pill pill-neutral">${escapeHtml(v.region)}</span>
            <span class="status-pill status-enabled">${escapeHtml(v.state)}</span>
          </div>
        </button>
        <div class="vcn-group-body">
          <div class="inner-tabs">
            ${vTabBtn("details", "VPC Details", null)}
            ${vTabBtn("subnets", "Subnets", childSubnets.length)}
            ${vTabBtn("route_tables", "Route Tables", childRts.length)}
            ${vTabBtn("security_groups", "Security Groups", childSgs.length)}
            ${vTabBtn("network_acls", "Network ACLs", childNacls.length)}
            ${vTabBtn("gateways", "Gateways & Peering", childGws.length)}
            ${vTabBtn("endpoints", "VPC Endpoints", childEps.length)}
          </div>
          ${panelHtml}
        </div>
      </div>
    `;
  }).join("");

  return `<div class="vcn-group-list">${cards}</div>`;
}

function renderAwsSgCardsHtml(sgs, prefix = "sg") {
  if (!sgs.length) return `<div style="padding:12px;color:var(--text-muted);">No Security Groups found.</div>`;
  return sgs.map(sg => {
    const sKey = `${prefix}::${sg.account_id}::${sg.region}::${sg.group_id}`;
    const sOpen = isAwsFilteredActive() || expandedAwsSubCards.has(sKey);
    const inRules = sg.inbound_rules || [];
    const outRules = sg.outbound_rules || [];
    const allRules = [...inRules, ...outRules];
    const enis = sg.attached_enis || [];

    const eniRows = enis.length === 0
      ? `<tr><td colspan="6">No Elastic Network Interfaces (ENIs) currently attached to this Security Group.</td></tr>`
      : enis.map(e => `
          <tr>
            <td><code>${escapeHtml(e.eni_id)}</code></td>
            <td>${escapeHtml(e.interface_type)} ${e.instance_id !== "-" ? `(${escapeHtml(e.instance_id)})` : ""}</td>
            <td><span class="color-pill pill-neutral">${escapeHtml(e.private_ip)}</span></td>
            <td>${e.public_ip ? `<span class="color-pill pill-gw">${escapeHtml(e.public_ip)}</span>` : "-"}</td>
            <td><span class="color-pill pill-subnet">${escapeHtml(e.subnet_name)}</span></td>
            <td>${escapeHtml(e.description)}</td>
          </tr>
        `).join("");

    const ruleRows = allRules.length === 0
      ? `<tr><td colspan="6">No rules configured in this Security Group.</td></tr>`
      : allRules.map(r => `
          <tr>
            <td><span class="status-pill ${r.direction === "INBOUND" ? "status-enabled" : "status-disabled"}">${escapeHtml(r.direction)}</span></td>
            <td><span class="color-pill pill-nsg">${escapeHtml(r.protocol)}</span></td>
            <td>${escapeHtml(r.port_range)}</td>
            <td>${escapeHtml(r.target)}</td>
            <td>${escapeHtml(r.target_type)}</td>
            <td>${escapeHtml(r.description)}</td>
          </tr>
        `).join("");

    return `
      <div class="sub-group-card ${sOpen ? "expanded" : ""}">
        <button type="button" class="sub-group-header" onclick="toggleAwsSubCard('${escapeAttr(sKey)}')">
          <div class="vcn-group-left">
            ${chevronSvg()}
            <span class="color-pill pill-nsg">Security Group</span>
            <span>${escapeHtml(sg.display_name)}</span>
            <span class="field-hint">(${escapeHtml(sg.group_id)})</span>
          </div>
          <div class="vcn-group-right">
            <span class="color-pill pill-vcn">${enis.length} Attached ENI(s)</span>
            <span class="color-pill pill-subnet">${inRules.length} Inbound</span>
            <span class="color-pill pill-neutral">${outRules.length} Outbound</span>
          </div>
        </button>
        <div class="sub-group-body">
          <div class="line-stack">
            <div style="font-size:12.5px;color:var(--text-muted);padding:2px 4px;">Description: ${escapeHtml(sg.description)}</div>
            <div class="table-wrap" style="border:1px solid var(--border-color);border-radius:6px;">
              <table>
                <thead><tr><th>Attached ENI</th><th>Type / Instance</th><th>Private IP</th><th>Public IP</th><th>Subnet</th><th>Description</th></tr></thead>
                <tbody>${eniRows}</tbody>
              </table>
            </div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Direction</th><th>Protocol</th><th>Port Range</th><th>Source / Destination</th><th>Type</th><th>Description</th></tr></thead>
                <tbody>${ruleRows}</tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    `;
  }).join("");
}

function renderAwsNaclCardsHtml(nacls, prefix = "nacl") {
  if (!nacls.length) return `<div style="padding:12px;color:var(--text-muted);">No Network ACLs found.</div>`;
  return nacls.map(n => {
    const nKey = `${prefix}::${n.account_id}::${n.region}::${n.network_acl_id}`;
    const nOpen = isAwsFilteredActive() || expandedAwsSubCards.has(nKey);
    const inRules = n.inbound_rules || [];
    const outRules = n.outbound_rules || [];
    const allRules = [...inRules, ...outRules];

    const rows = allRules.length === 0
      ? `<tr><td colspan="6">No NACL entries found.</td></tr>`
      : allRules.map(r => `
          <tr>
            <td><span class="status-pill ${r.direction === "INBOUND" ? "status-enabled" : "status-disabled"}">${escapeHtml(r.direction)}</span></td>
            <td><strong>${escapeHtml(r.rule_number)}</strong></td>
            <td><span class="status-pill ${r.rule_action === "ALLOW" ? "status-enabled" : "status-error"}">${escapeHtml(r.rule_action)}</span></td>
            <td><span class="color-pill pill-sec">${escapeHtml(r.protocol)}</span></td>
            <td>${escapeHtml(r.port_range)}</td>
            <td>${escapeHtml(r.cidr)}</td>
          </tr>
        `).join("");

    return `
      <div class="sub-group-card ${nOpen ? "expanded" : ""}">
        <button type="button" class="sub-group-header" onclick="toggleAwsSubCard('${escapeAttr(nKey)}')">
          <div class="vcn-group-left">
            ${chevronSvg()}
            <span class="color-pill pill-sec">Network ACL</span>
            <span>${escapeHtml(n.display_name)}</span>
            <span class="field-hint">(${escapeHtml(n.network_acl_id)})</span>
            ${n.is_default ? `<span class="color-pill pill-comp">Default</span>` : ""}
          </div>
          <div class="vcn-group-right">
            <span class="color-pill pill-subnet">${(n.associated_subnet_ids || []).length} Subnet(s)</span>
            <span class="color-pill pill-neutral">${inRules.length} In / ${outRules.length} Out</span>
          </div>
        </button>
        <div class="sub-group-body">
          <div style="font-size:12.5px;color:var(--text-muted);padding:4px 6px;">
            Associated Subnets: ${escapeHtml((n.associated_subnet_names || []).join(", ") || "None")}
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Direction</th><th>Rule #</th><th>Action</th><th>Protocol</th><th>Port Range</th><th>Source / Destination CIDR</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </div>
      </div>
    `;
  }).join("");
}

function renderAwsSubnetsView() {
  const items = filterAwsResourceList(awsVpcData.subnets, s => `${s.availability_zone} ${s.subnet_access} ${s.route_table_name}`);
  if (!items.length) return `<div class="empty-state">No Subnets match the current filter.</div>`;

  const groups = groupAwsItemsByVpc(items);
  const cards = groups.map(g => {
    const isOpen = isAwsFilteredActive() || expandedAwsVpcGroups.has(g.key);
    const rows = g.items.map(s => `
      <tr>
        <td>${escapeHtml(s.display_name)}<div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(s.subnet_id)}</div></td>
        <td><span class="color-pill pill-subnet">${escapeHtml(s.cidr_block)}</span></td>
        <td><span class="status-pill ${s.subnet_access === "Public" ? "status-enabled" : "status-disabled"}">${escapeHtml(s.subnet_access)}</span></td>
        <td>${escapeHtml(s.availability_zone)}</td>
        <td>${escapeHtml(String(s.available_ip_count))}</td>
        <td>${s.map_public_ip_on_launch ? "Yes" : "No"}</td>
        <td><span class="color-pill pill-rt">${escapeHtml(s.route_table_name)}</span></td>
        <td><span class="color-pill pill-sec">${escapeHtml(s.network_acl_name)}</span></td>
        <td><span class="status-pill status-enabled">${escapeHtml(s.state)}</span></td>
      </tr>
    `).join("");
    return `
      <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-aws-vpc-key="${escapeAttr(g.key)}">
        <button type="button" class="vcn-group-header" onclick="toggleAwsVpcGroup('${escapeAttr(g.key)}')">
          <div class="vcn-group-left">
            ${chevronSvg()}
            <span class="icon-badge icon-vcn">${vcnIconSvg()}</span>
            <span class="vcn-group-title">VPC: ${escapeHtml(g.vpcName)}</span>
            ${g.cidr ? `<span class="color-pill pill-vcn">${escapeHtml(g.cidr)}</span>` : ""}
          </div>
          <div class="vcn-group-right">
            <span class="color-pill pill-subnet">${g.items.length} Subnet(s)</span>
            <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
          </div>
        </button>
        <div class="vcn-group-body">
          <div class="table-wrap">
            <table>
              <thead><tr><th>Subnet</th><th>IPv4 CIDR</th><th>Access</th><th>AZ</th><th>Available IPs</th><th>Auto Public IP</th><th>Route Table</th><th>Network ACL</th><th>State</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </div>
      </div>
    `;
  }).join("");
  return `<div class="vcn-group-list">${cards}</div>`;
}

function renderAwsRouteTablesView() {
  const items = filterAwsResourceList(awsVpcData.route_tables, rt => (rt.routes || []).map(r => `${r.destination} ${r.target}`).join(" "));
  if (!items.length) return `<div class="empty-state">No Route Tables match the current filter.</div>`;

  const groups = groupAwsItemsByVpc(items);
  const cards = groups.map(g => {
    const isOpen = isAwsFilteredActive() || expandedAwsVpcGroups.has(g.key);
    const rtCards = g.items.map(rt => {
      const subKey = `awsrt::${rt.account_id}::${rt.region}::${rt.route_table_id}`;
      const subOpen = isAwsFilteredActive() || expandedAwsSubCards.has(subKey);
      const routes = rt.routes || [];
      const rows = routes.length === 0
        ? `<tr><td colspan="4">No routes configured.</td></tr>`
        : routes.map(r => `
            <tr>
              <td><span class="color-pill pill-rt">${escapeHtml(r.destination)}</span></td>
              <td><span class="color-pill pill-gw">${escapeHtml(r.target)}</span> <span class="field-hint">(${escapeHtml(r.target_type)})</span></td>
              <td>${escapeHtml(r.origin)}</td>
              <td><span class="status-pill ${r.state === "active" ? "status-enabled" : "status-error"}">${escapeHtml(r.state)}</span></td>
            </tr>
          `).join("");
      return `
        <div class="sub-group-card ${subOpen ? "expanded" : ""}">
          <button type="button" class="sub-group-header" onclick="toggleAwsSubCard('${escapeAttr(subKey)}')">
            <div class="vcn-group-left">
              ${chevronSvg()}
              <span class="color-pill pill-rt">Route Table</span>
              <span>${escapeHtml(rt.display_name)}</span>
              <span class="field-hint">(${escapeHtml(rt.route_table_id)})</span>
              ${rt.is_main ? `<span class="color-pill pill-vcn">Main</span>` : ""}
            </div>
            <div class="vcn-group-right">
              <span class="color-pill pill-subnet">${(rt.associated_subnet_ids || []).length} Subnet Assoc</span>
              <span class="color-pill pill-rt">${routes.length} Route(s)</span>
            </div>
          </button>
          <div class="sub-group-body">
            <div style="font-size:12.5px;color:var(--text-muted);padding:4px 6px;">
              Associated Subnets: ${escapeHtml((rt.associated_subnet_names || []).join(", ") || (rt.is_main ? "Default for unassociated subnets in VPC" : "None"))}
            </div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Destination</th><th>Target</th><th>Origin</th><th>Status</th></tr></thead>
                <tbody>${rows}</tbody>
              </table>
            </div>
          </div>
        </div>
      `;
    }).join("");
    return `
      <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-aws-vpc-key="${escapeAttr(g.key)}">
        <button type="button" class="vcn-group-header" onclick="toggleAwsVpcGroup('${escapeAttr(g.key)}')">
          <div class="vcn-group-left">
            ${chevronSvg()}
            <span class="icon-badge icon-vcn">${vcnIconSvg()}</span>
            <span class="vcn-group-title">VPC: ${escapeHtml(g.vpcName)}</span>
            ${g.cidr ? `<span class="color-pill pill-vcn">${escapeHtml(g.cidr)}</span>` : ""}
          </div>
          <div class="vcn-group-right">
            <span class="color-pill pill-rt">${g.items.length} Route Table(s)</span>
            <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
          </div>
        </button>
        <div class="vcn-group-body"><div class="sub-group-list">${rtCards}</div></div>
      </div>
    `;
  }).join("");
  return `<div class="vcn-group-list">${cards}</div>`;
}

function renderAwsSecurityGroupsView() {
  const items = filterAwsResourceList(awsVpcData.security_groups, sg =>
    [...(sg.inbound_rules || []), ...(sg.outbound_rules || [])].map(r => `${r.target} ${r.protocol} ${r.port_range}`).join(" ")
  );
  if (!items.length) return `<div class="empty-state">No Security Groups match the current filter.</div>`;

  const groups = groupAwsItemsByVpc(items);
  const cards = groups.map(g => {
    const isOpen = isAwsFilteredActive() || expandedAwsVpcGroups.has(g.key);
    return `
      <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-aws-vpc-key="${escapeAttr(g.key)}">
        <button type="button" class="vcn-group-header" onclick="toggleAwsVpcGroup('${escapeAttr(g.key)}')">
          <div class="vcn-group-left">
            ${chevronSvg()}
            <span class="icon-badge icon-vcn">${vcnIconSvg()}</span>
            <span class="vcn-group-title">VPC: ${escapeHtml(g.vpcName)}</span>
            ${g.cidr ? `<span class="color-pill pill-vcn">${escapeHtml(g.cidr)}</span>` : ""}
          </div>
          <div class="vcn-group-right">
            <span class="color-pill pill-nsg">${g.items.length} Security Group(s)</span>
            <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
          </div>
        </button>
        <div class="vcn-group-body"><div class="sub-group-list">${renderAwsSgCardsHtml(g.items, "tab")}</div></div>
      </div>
    `;
  }).join("");
  return `<div class="vcn-group-list">${cards}</div>`;
}

function renderAwsNaclsView() {
  const items = filterAwsResourceList(awsVpcData.network_acls, n =>
    [...(n.inbound_rules || []), ...(n.outbound_rules || [])].map(r => `${r.cidr} ${r.protocol} ${r.rule_action}`).join(" ")
  );
  if (!items.length) return `<div class="empty-state">No Network ACLs match the current filter.</div>`;

  const groups = groupAwsItemsByVpc(items);
  const cards = groups.map(g => {
    const isOpen = isAwsFilteredActive() || expandedAwsVpcGroups.has(g.key);
    return `
      <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-aws-vpc-key="${escapeAttr(g.key)}">
        <button type="button" class="vcn-group-header" onclick="toggleAwsVpcGroup('${escapeAttr(g.key)}')">
          <div class="vcn-group-left">
            ${chevronSvg()}
            <span class="icon-badge icon-vcn">${vcnIconSvg()}</span>
            <span class="vcn-group-title">VPC: ${escapeHtml(g.vpcName)}</span>
            ${g.cidr ? `<span class="color-pill pill-vcn">${escapeHtml(g.cidr)}</span>` : ""}
          </div>
          <div class="vcn-group-right">
            <span class="color-pill pill-sec">${g.items.length} Network ACL(s)</span>
            <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
          </div>
        </button>
        <div class="vcn-group-body"><div class="sub-group-list">${renderAwsNaclCardsHtml(g.items, "tab")}</div></div>
      </div>
    `;
  }).join("");
  return `<div class="vcn-group-list">${cards}</div>`;
}

function renderAwsGatewaysView() {
  const all = filterAwsResourceList(awsVpcData.gateways, g => `${g.gateway_type} ${g.details}`);
  const items = awsGatewayTypeFilter === "ALL" ? all : all.filter(g => g.gateway_type === awsGatewayTypeFilter);
  if (!items.length) return `<div class="empty-state">No Gateways or Peering Connections match the current filter.</div>`;

  const groups = groupAwsItemsByVpc(items);
  const cards = groups.map(g => {
    const isOpen = isAwsFilteredActive() || awsGatewayTypeFilter !== "ALL" || expandedAwsVpcGroups.has(g.key);
    const rows = g.items.map(gw => `
      <tr>
        <td>${escapeHtml(gw.display_name)}<div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(gw.id)}</div></td>
        <td><span class="color-pill pill-gw">${escapeHtml(gw.gateway_type)}</span></td>
        <td>${escapeHtml(gw.details || "-")}</td>
        <td>${escapeHtml(gw.region)}</td>
        <td><span class="status-pill status-enabled">${escapeHtml(gw.state)}</span></td>
      </tr>
    `).join("");
    return `
      <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-aws-vpc-key="${escapeAttr(g.key)}">
        <button type="button" class="vcn-group-header" onclick="toggleAwsVpcGroup('${escapeAttr(g.key)}')">
          <div class="vcn-group-left">
            ${chevronSvg()}
            <span class="icon-badge icon-vcn">${vcnIconSvg()}</span>
            <span class="vcn-group-title">VPC: ${escapeHtml(g.vpcName)}</span>
            ${g.cidr ? `<span class="color-pill pill-vcn">${escapeHtml(g.cidr)}</span>` : ""}
          </div>
          <div class="vcn-group-right">
            <span class="color-pill pill-gw">${g.items.length} Gateway(s)</span>
            <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
          </div>
        </button>
        <div class="vcn-group-body">
          <div class="table-wrap">
            <table>
              <thead><tr><th>Gateway / Peering</th><th>Type</th><th>Configuration Details</th><th>Region</th><th>State</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </div>
      </div>
    `;
  }).join("");
  return `<div class="vcn-group-list">${cards}</div>`;
}

function renderAwsEndpointsView() {
  const items = filterAwsResourceList(awsVpcData.endpoints, ep => `${ep.service_name} ${ep.endpoint_type}`);
  if (!items.length) return `<div class="empty-state">No VPC Endpoints match the current filter.</div>`;

  const groups = groupAwsItemsByVpc(items);
  const cards = groups.map(g => {
    const isOpen = isAwsFilteredActive() || expandedAwsVpcGroups.has(g.key);
    const rows = g.items.map(ep => `
      <tr>
        <td>${escapeHtml(ep.display_name)}<div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(ep.vpc_endpoint_id)}</div></td>
        <td><code>${escapeHtml(ep.service_name)}</code></td>
        <td><span class="color-pill pill-vcn">${escapeHtml(ep.endpoint_type)}</span></td>
        <td>${ep.private_dns_enabled ? "Enabled" : "Disabled"}</td>
        <td>${escapeHtml((ep.subnet_names || []).join(", ") || (ep.route_table_ids || []).join(", ") || "-")}</td>
        <td>${(ep.dns_names || []).length ? escapeHtml(ep.dns_names[0]) : "-"}</td>
        <td><span class="status-pill status-enabled">${escapeHtml(ep.state)}</span></td>
      </tr>
    `).join("");
    return `
      <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-aws-vpc-key="${escapeAttr(g.key)}">
        <button type="button" class="vcn-group-header" onclick="toggleAwsVpcGroup('${escapeAttr(g.key)}')">
          <div class="vcn-group-left">
            ${chevronSvg()}
            <span class="icon-badge icon-vcn">${vcnIconSvg()}</span>
            <span class="vcn-group-title">VPC: ${escapeHtml(g.vpcName)}</span>
            ${g.cidr ? `<span class="color-pill pill-vcn">${escapeHtml(g.cidr)}</span>` : ""}
          </div>
          <div class="vcn-group-right">
            <span class="color-pill pill-vcn">${g.items.length} Endpoint(s)</span>
            <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
          </div>
        </button>
        <div class="vcn-group-body">
          <div class="table-wrap">
            <table>
              <thead><tr><th>Endpoint</th><th>Service Name</th><th>Type</th><th>Private DNS</th><th>Subnets / Route Tables</th><th>Primary DNS</th><th>State</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </div>
      </div>
    `;
  }).join("");
  return `<div class="vcn-group-list">${cards}</div>`;
}

// ==================== AWS EC2 COMPUTE MODULE ====================

function awsKvRow(label, val) {
  return `<div class="line-kv-row"><span class="line-kv-key">${escapeHtml(label)}</span><span class="line-kv-val">${val}</span></div>`;
}

function awsFmtBytes(b) {
  if (b === null || b === undefined) return "-";
  const num = Number(b);
  if (Number.isNaN(num)) return "-";
  if (num < 1024) return `${num} B`;
  if (num < 1048576) return `${(num / 1024).toFixed(1)} KB`;
  if (num < 1073741824) return `${(num / 1048576).toFixed(2)} MB`;
  return `${(num / 1073741824).toFixed(2)} GB`;
}

function awsStatePill(state) {
  const s = String(state || "-");
  const lower = s.toLowerCase();
  const isGood = ["running", "available", "active", "ok", "inservice", "enabled"].includes(lower);
  const isWarn = ["pending", "stopping", "initializing", "insufficient-data"].includes(lower);
  const cls = isGood ? "status-enabled" : (isWarn ? "status-warning" : "status-disabled");
  return `<span class="status-pill ${cls}">${escapeHtml(s)}</span>`;
}

function setAwsCompTab(tabId) {
  activeAwsCompTab = tabId;
  sessionStorage.setItem("nmon_aws_comp_tab", tabId);
  awsCompStateFilter = "ALL";
  renderAwsComputeControlsAndBody(true);
}

function toggleAwsCompItem(key) {
  if (expandedAwsCompItems.has(key)) expandedAwsCompItems.delete(key);
  else expandedAwsCompItems.add(key);
  renderAwsComputeBodyOnly(false);
}

function setAwsCompInnerTab(instKey, tabKey) {
  awsCompInnerTab[instKey] = tabKey;
  renderAwsComputeBodyOnly(false);
}

function expandAllAwsComputeItems() {
  document.querySelectorAll("[data-aws-comp-item]").forEach(el => {
    const k = el.getAttribute("data-aws-comp-item");
    if (k) expandedAwsCompItems.add(k);
  });
  renderAwsComputeBodyOnly(false);
}

function collapseAllAwsComputeItems() {
  expandedAwsCompItems.clear();
  renderAwsComputeBodyOnly(false);
}

function selectAwsCompFilter(kind, value) {
  closeAllDropdowns();
  if (kind === "account") {
    awsCompAccountFilter = value;
    awsCompVpcFilter = "ALL";
  } else if (kind === "region") {
    awsCompRegionFilter = value;
    awsCompVpcFilter = "ALL";
  } else if (kind === "vpc") {
    awsCompVpcFilter = value;
  } else if (kind === "state") {
    awsCompStateFilter = value;
  }
  renderAwsComputeControlsAndBody(false);
}

function buildAwsCompDropdown(id, kind, selectedValue, options, dotColor) {
  const active = options.find(o => o.value === selectedValue) || options[0] || { label: "All", color: dotColor };
  const optsHtml = options.map(opt => `
    <button type="button" class="graphic-option ${opt.value === selectedValue ? "selected" : ""}" onclick="selectAwsCompFilter('${kind}', '${escapeAttr(opt.value)}')">
      <span class="dot-indicator" style="background-color:${opt.color || dotColor};"></span>
      <span>${escapeHtml(opt.label)}</span>
    </button>
  `).join("");
  return `
    <div class="graphic-select" id="dd-${id}">
      <button type="button" class="graphic-select-btn" onclick="toggleGraphicDropdown('${id}', event)">
        <span style="display:flex;align-items:center;gap:8px;overflow:hidden;">
          <span class="dot-indicator" style="background-color:${active.color || dotColor};"></span>
          <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(active.label)}</span>
        </span>
        ${chevronSvg()}
      </button>
      <div class="graphic-select-menu">${optsHtml}</div>
    </div>
  `;
}

function renderAwsComputeModule(container, stageClass) {
  const syncInfo = awsComputeData.sync_info || {};
  const errorHtml = awsApiError
    ? `<div class="alert-error"><span>${escapeHtml(awsApiError)}</span></div>`
    : (syncInfo.last_error ? `<div class="alert-error"><span>Sync warning: ${escapeHtml(syncInfo.last_error)}</span></div>` : "");

  container.innerHTML = `
    <div class="${stageClass}" style="display:flex;flex-direction:column;flex:1;min-height:0;">
      ${errorHtml}
      <div class="sync-bar">
        <div class="sync-meta">
          <span class="sync-chip">
            <span class="dot-indicator" style="background-color:#ff9900;"></span>
            AWS Amazon EC2 Compute
          </span>
          <span class="sync-chip">
            <span class="dot-indicator" style="background-color:#10b981;"></span>
            Last Sync: ${escapeHtml(formatUtc(syncInfo.last_sync_at))}
          </span>
          <span class="sync-chip">
            <span class="dot-indicator" style="background-color:var(--vcn-accent);"></span>
            CloudWatch Telemetry: 60s · Inventory: ${escapeHtml(String(syncInfo.sync_interval_minutes || 60))} mins
          </span>
          ${syncInfo.next_sync_at ? `<span class="sync-chip">Next Sync: ${escapeHtml(formatUtc(syncInfo.next_sync_at))}</span>` : ""}
        </div>
        <div class="sync-controls" id="awsCompSyncControlsBar"></div>
      </div>
      <div class="net-tabs" id="awsCompTabsBar"></div>
      <div class="tab-toolbar" id="awsCompFilterToolbar"></div>
      <div id="awsCompTabBody" style="flex:1;display:flex;flex-direction:column;"></div>
    </div>
  `;
  renderAwsComputeControlsAndBody(false);
}

function renderAwsComputeControlsAndBody(animateBody) {
  const summary = awsComputeData.summary || {};

  const controlsEl = document.getElementById("awsCompSyncControlsBar");
  if (controlsEl) {
    const acctOpts = [
      { value: "ALL", label: "All AWS Accounts", color: "#64748b" },
      ...awsAccounts.map(a => ({ value: a.id, label: `${a.account_label || a.account_name || a.account_id} (${a.account_id || ""})`, color: "#ff9900" }))
    ];
    const allItems = [
      ...(awsComputeData.instances || []),
      ...(awsComputeData.dedicated_hosts || []),
      ...(awsComputeData.launch_templates || []),
      ...(awsComputeData.amis || [])
    ];
    const allRegions = Array.from(new Set(allItems.map(x => x.region).filter(Boolean))).sort();
    const regOpts = [
      { value: "ALL", label: "All Regions", color: "#64748b" },
      ...allRegions.map(r => ({ value: r, label: r, color: "#0ea5e9" }))
    ];

    controlsEl.innerHTML = `
      ${buildAwsCompDropdown("awsCompAcct", "account", awsCompAccountFilter, acctOpts, "#ff9900")}
      ${buildAwsCompDropdown("awsCompReg", "region", awsCompRegionFilter, regOpts, "#0ea5e9")}
      <input type="text" class="filter-input" id="awsCompSearchBox" placeholder="Search instance, ID, type, IP..." value="${escapeHtml(awsCompSearchFilter)}" oninput="awsCompSearchFilter=this.value; renderAwsComputeBodyOnly(false);" />
      <button type="button" class="btn-primary" onclick="syncAwsComputeNow()" ${awsCompIsSyncing ? "disabled" : ""}>
        ${awsCompIsSyncing ? "Syncing AWS..." : "Sync Now"}
      </button>
    `;
  }

  const tabsEl = document.getElementById("awsCompTabsBar");
  if (tabsEl) {
    const cntMap = {
      instances: summary.instances || 0,
      maintenance_events: summary.maintenance_events || 0,
      dedicated_hosts: summary.dedicated_hosts || 0,
      launch_templates: summary.launch_templates || 0,
      auto_scaling_groups: summary.auto_scaling_groups || 0,
      placement_groups: summary.placement_groups || 0,
      capacity_reservations: summary.capacity_reservations || 0,
      amis: (summary.amis || 0) + (summary.key_pairs || 0)
    };
    tabsEl.innerHTML = AWS_COMPUTE_TABS.map(tab => `
      <button type="button" class="net-tab ${activeAwsCompTab === tab.id ? "active" : ""}" onclick="setAwsCompTab('${tab.id}')">
        <span>${escapeHtml(tab.label)}</span>
        <span class="tab-count">${cntMap[tab.id] ?? 0}</span>
      </button>
    `).join("");
  }

  const toolbarEl = document.getElementById("awsCompFilterToolbar");
  if (toolbarEl) {
    if (awsAccounts.length === 0) {
      toolbarEl.innerHTML = "";
    } else {
      const scopedInsts = (awsComputeData.instances || []).filter(x => {
        if (awsCompAccountFilter !== "ALL" && x.account_db_id !== awsCompAccountFilter) return false;
        if (awsCompRegionFilter !== "ALL" && x.region !== awsCompRegionFilter) return false;
        return true;
      });
      const vpcIds = Array.from(new Set(scopedInsts.map(x => x.vpc_id).filter(Boolean))).sort();
      const vpcOpts = [
        { value: "ALL", label: "All VPCs", color: "#ff9900" },
        ...vpcIds.map(vid => {
          const sample = scopedInsts.find(x => x.vpc_id === vid);
          const lbl = sample && sample.vpc_name && sample.vpc_name !== vid ? `${sample.vpc_name} (${vid})` : vid;
          return { value: vid, label: lbl, color: "#ff9900" };
        })
      ];
      const states = Array.from(new Set(scopedInsts.map(x => x.state).filter(Boolean))).sort();
      const stateOpts = [
        { value: "ALL", label: "All States", color: "#16a34a" },
        ...states.map(s => ({ value: s, label: s, color: s === "running" ? "#16a34a" : "#64748b" }))
      ];

      toolbarEl.innerHTML = `
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          ${activeAwsCompTab === "instances" && vpcOpts.length > 1 ? buildAwsCompDropdown("awsCompVpc", "vpc", awsCompVpcFilter, vpcOpts, "#ff9900") : ""}
          ${activeAwsCompTab === "instances" && stateOpts.length > 1 ? buildAwsCompDropdown("awsCompState", "state", awsCompStateFilter, stateOpts, "#16a34a") : ""}
        </div>
        ${activeAwsCompTab === "instances" ? `
          <div style="display:flex;align-items:center;gap:6px;">
            <button type="button" class="btn-secondary" onclick="expandAllAwsComputeItems()">Expand All</button>
            <button type="button" class="btn-secondary" onclick="collapseAllAwsComputeItems()">Collapse All</button>
          </div>
        ` : ""}
      `;
    }
  }

  renderAwsComputeBodyOnly(animateBody);
}

function filterAwsComputeList(items, extraFn) {
  const q = awsCompSearchFilter.trim().toLowerCase();
  return (items || []).filter(item => {
    if (awsCompAccountFilter !== "ALL" && item.account_db_id !== awsCompAccountFilter) return false;
    if (awsCompRegionFilter !== "ALL" && item.region !== awsCompRegionFilter) return false;
    if (activeAwsCompTab === "instances" && awsCompVpcFilter !== "ALL" && item.vpc_id !== awsCompVpcFilter) return false;
    if (activeAwsCompTab === "instances" && awsCompStateFilter !== "ALL" && item.state !== awsCompStateFilter) return false;
    if (!q) return true;
    const txt = [
      item.display_name,
      item.id,
      item.instance_id,
      item.instance_type,
      item.private_ip,
      item.public_ip,
      item.vpc_name,
      item.subnet_name,
      item.availability_zone,
      item.region,
      item.state,
      extraFn ? extraFn(item) : ""
    ].join(" ").toLowerCase();
    return txt.includes(q);
  });
}

function renderAwsComputeBodyOnly(animate = false) {
  const target = document.getElementById("awsCompTabBody");
  if (!target) return;
  const animClass = animate ? "animate-stage" : "";

  if (awsAccounts.length === 0) {
    target.innerHTML = `
      <div class="empty-state ${animClass}">
        No AWS account onboarded yet.<br/>
        Click the <strong>AWS</strong> card above or go to <strong>Settings</strong> to authenticate your AWS account, then sync live Amazon EC2 resources.
      </div>
    `;
    return;
  }

  let html = "";
  if (activeAwsCompTab === "instances") html = renderAwsEc2InstancesView();
  else if (activeAwsCompTab === "maintenance_events") html = renderAwsScheduledEventsView();
  else if (activeAwsCompTab === "dedicated_hosts") html = renderAwsDedicatedHostsView();
  else if (activeAwsCompTab === "launch_templates") html = renderAwsLaunchTemplatesView();
  else if (activeAwsCompTab === "auto_scaling_groups") html = renderAwsAsgView();
  else if (activeAwsCompTab === "placement_groups") html = renderAwsPlacementGroupsView();
  else if (activeAwsCompTab === "capacity_reservations") html = renderAwsCapacityReservationsView();
  else if (activeAwsCompTab === "amis") html = renderAwsAmisAndKeyPairsView();

  target.innerHTML = `<div class="${animClass}">${html}</div>`;
}

function renderAwsEc2InstancesView() {
  const items = filterAwsComputeList(awsComputeData.instances, i =>
    `${i.platform_details} ${i.image_id} ${i.image_name} ${i.key_name} ${(i.security_groups || []).map(g => `${g.group_id} ${g.group_name}`).join(" ")}`
  );
  if (!items.length) {
    return `<div class="empty-state">No EC2 instances match the current filter. Click Sync Now to fetch from AWS.</div>`;
  }

  const cards = items.map(inst => {
    const itemKey = `awsec2::${inst.account_id}::${inst.region}::${inst.instance_id}`;
    const isOpen = expandedAwsCompItems.has(itemKey);
    const curTab = awsCompInnerTab[itemKey] || "details";
    const enis = inst.enis || [];
    const vols = inst.volumes || [];
    const sgs = inst.security_groups || [];
    const evs = inst.scheduled_events || [];
    const tags = inst.tags || {};

    const hasCpu = inst.cpu_percent !== null && inst.cpu_percent !== undefined;
    const cpuPct = hasCpu ? Math.max(0, Math.min(100, Number(inst.cpu_percent) || 0)) : 0;
    const cpuColor = !hasCpu ? "#94a3b8" : (cpuPct >= 85 ? "#dc2626" : (cpuPct >= 65 ? "#d97706" : "#0ea5e9"));

    const tabBtn = (tId, label, cnt) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="setAwsCompInnerTab('${escapeAttr(itemKey)}', '${tId}')">${label}${cnt !== null ? ` <span class="tab-count">${cnt}</span>` : ""}</button>`;

    let panelHtml = "";
    if (curTab === "details") {
      const ipText = inst.public_ip
        ? `${escapeHtml(inst.private_ip)} (Private) · ${escapeHtml(inst.public_ip)} (Public)`
        : `${escapeHtml(inst.private_ip)} (Private Only)`;
      panelHtml = `
        <div class="inst-detail-grid">
          <div class="line-section inst-card-net">
            <div class="line-section-head">
              <span style="color:var(--vcn-accent);">Instance Summary &amp; Placement</span>
              ${awsStatePill(inst.state)}
            </div>
            <div class="line-kv-list">
              ${awsKvRow("Instance ID", `<code>${escapeHtml(inst.instance_id)}</code>`)}
              ${awsKvRow("Account / Region", `${escapeHtml(inst.account_label || inst.account_id)} (${escapeHtml(inst.region)})`)}
              ${awsKvRow("Availability Zone", escapeHtml(inst.availability_zone))}
              ${awsKvRow("VPC / Subnet", `${escapeHtml(inst.vpc_name)} / ${escapeHtml(inst.subnet_name)}`)}
              ${awsKvRow("Private / Public IPv4", ipText)}
              ${awsKvRow("Private DNS", `<code>${escapeHtml(inst.private_dns_name)}</code>`)}
              ${inst.public_dns_name && inst.public_dns_name !== "-" ? awsKvRow("Public DNS", `<code>${escapeHtml(inst.public_dns_name)}</code>`) : ""}
              ${awsKvRow("Lifecycle / Tenancy", `${escapeHtml(inst.lifecycle)} · ${escapeHtml(inst.tenancy)}`)}
              ${awsKvRow("Launch Time", escapeHtml(formatUtc(inst.launch_time)))}
            </div>
          </div>

          <div class="line-section inst-card-compute">
            <div class="line-section-head">
              <span style="color:var(--rt-accent);">Instance Type, Compute &amp; AMI</span>
              <span class="color-pill pill-rt">${escapeHtml(inst.instance_type)}</span>
            </div>
            <div class="line-kv-list">
              ${awsKvRow("Instance Type", escapeHtml(inst.instance_type))}
              ${awsKvRow("vCPUs / Cores", `${inst.vcpus ?? "-"} vCPUs (${inst.cores ?? "-"} Cores · ${inst.threads_per_core ?? "-"} Threads/Core)`)}
              ${awsKvRow("Memory", inst.memory_gb !== null && inst.memory_gb !== undefined ? `${inst.memory_gb} GiB` : "-")}
              ${awsKvRow("Network Performance", escapeHtml(inst.network_performance))}
              ${awsKvRow("Platform / OS", escapeHtml(inst.platform_details))}
              ${awsKvRow("AMI ID / Name", `${escapeHtml(inst.image_id)} (${escapeHtml(inst.image_name)})`)}
              ${awsKvRow("Architecture / Virtualization", `${escapeHtml(inst.architecture)} · ${escapeHtml(inst.virtualization_type)} · Boot: ${escapeHtml(inst.boot_mode)}`)}
              ${awsKvRow("EBS Optimized / ENA", `EBS Optimized: ${inst.ebs_optimized ? "Yes" : "No"} · ENA: ${inst.ena_support ? "Yes" : "No"}`)}
              ${inst.placement_group ? awsKvRow("Placement Group", escapeHtml(inst.placement_group)) : ""}
              ${inst.host_id ? awsKvRow("Dedicated Host ID", `<code>${escapeHtml(inst.host_id)}</code>`) : ""}
              ${inst.capacity_reservation_id ? awsKvRow("Capacity Reservation", `<code>${escapeHtml(inst.capacity_reservation_id)}</code>`) : ""}
              ${inst.gpu_count ? awsKvRow("GPUs", `${inst.gpu_count} (${escapeHtml(inst.gpu_description)})`) : ""}
            </div>
          </div>
        </div>
      `;
    } else if (curTab === "networking") {
      const eniRows = enis.length === 0
        ? `<tr><td colspan="9">No Elastic Network Interfaces attached.</td></tr>`
        : enis.map(e => `
            <tr>
              <td><code>${escapeHtml(e.eni_id)}</code> ${e.is_primary ? `<span class="color-pill pill-vcn">eth${e.device_index}</span>` : `eth${e.device_index}`}</td>
              <td>${escapeHtml(e.vpc_name)}</td>
              <td>${escapeHtml(e.subnet_name)}</td>
              <td><span class="color-pill pill-neutral">${escapeHtml(e.private_ip)}</span></td>
              <td>${e.public_ip ? `<span class="color-pill pill-gw">${escapeHtml(e.public_ip)}</span>` : "-"}</td>
              <td>${(e.security_groups || []).map(g => `<span class="color-pill pill-nsg">${escapeHtml(g.group_name || g.group_id)}</span>`).join(" ") || "-"}</td>
              <td><code>${escapeHtml(e.mac_address)}</code></td>
              <td>${e.source_dest_check ? "Enabled" : "Disabled"}</td>
              <td>${awsStatePill(e.status)}</td>
            </tr>
          `).join("");
      panelHtml = `
        <div class="line-section inst-card-net">
          <div class="line-section-head">
            <span style="color:var(--vcn-accent);">Elastic Network Interfaces (ENIs)</span>
            <span class="color-pill pill-vcn">${enis.length} ENI(s)</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>ENI ID</th><th>VPC</th><th>Subnet</th><th>Private IP</th><th>Public IP</th><th>Security Groups</th><th>MAC</th><th>Src/Dst Check</th><th>Status</th></tr></thead>
              <tbody>${eniRows}</tbody>
            </table>
          </div>
        </div>
      `;
    } else if (curTab === "storage") {
      const totalGb = vols.reduce((sum, v) => sum + (Number(v.size_gb) || 0), 0);
      const volRows = vols.length === 0
        ? `<tr><td colspan="9">No EBS volumes attached.</td></tr>`
        : vols.map(v => `
            <tr>
              <td>${escapeHtml(v.volume_name)}${v.is_root ? ` <span class="color-pill pill-vcn">Root</span>` : ""}</td>
              <td><code>${escapeHtml(v.volume_id)}</code></td>
              <td><code>${escapeHtml(v.device_name)}</code></td>
              <td><span class="color-pill pill-sec">${escapeHtml(v.volume_type)}</span></td>
              <td>${v.size_gb ?? "-"} GiB</td>
              <td>${v.iops ?? "-"} IOPS${v.throughput ? ` / ${v.throughput} MB/s` : ""}</td>
              <td><span class="status-pill ${v.encrypted ? "status-enabled" : "status-disabled"}">${v.encrypted ? "Encrypted" : "Unencrypted"}</span></td>
              <td>${v.delete_on_termination ? "Yes" : "No"}</td>
              <td>${awsStatePill(v.status)}</td>
            </tr>
          `).join("");
      panelHtml = `
        <div class="line-section inst-card-vol">
          <div class="line-section-head">
            <span style="color:var(--sec-accent);">EBS Block Storage &amp; Root Device (${escapeHtml(inst.root_device_type)} · ${escapeHtml(inst.root_device_name)})</span>
            <span class="color-pill pill-sec">${vols.length} Volume(s) · ${totalGb} GiB Total</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Volume Name</th><th>Volume ID</th><th>Device</th><th>Type</th><th>Size</th><th>IOPS / Throughput</th><th>Encryption</th><th>Delete on Term.</th><th>Status</th></tr></thead>
              <tbody>${volRows}</tbody>
            </table>
          </div>
        </div>
      `;
    } else if (curTab === "security") {
      panelHtml = `
        <div class="inst-detail-grid">
          <div class="line-section inst-card-agent">
            <div class="line-section-head">
              <span style="color:var(--nsg-accent);">IAM, IMDSv2 &amp; Access Security</span>
              <span class="color-pill pill-nsg">IMDSv2: ${escapeHtml(inst.imdsv2_http_tokens)}</span>
            </div>
            <div class="line-kv-list">
              ${awsKvRow("IAM Instance Profile", inst.iam_instance_profile_arn ? `<code>${escapeHtml(inst.iam_instance_profile_arn)}</code>` : "None attached")}
              ${awsKvRow("SSH Key Pair", escapeHtml(inst.key_name))}
              ${awsKvRow("IMDS HTTP Tokens (IMDSv2)", `<span class="status-pill ${inst.imdsv2_http_tokens === "required" ? "status-enabled" : "status-warning"}">${escapeHtml(inst.imdsv2_http_tokens)}</span>`)}
              ${awsKvRow("IMDS HTTP Endpoint", escapeHtml(inst.imds_http_endpoint))}
              ${awsKvRow("IMDS Hop Limit", inst.imds_hop_limit ?? "-")}
            </div>
          </div>
          <div class="line-section inst-card-net">
            <div class="line-section-head">
              <span style="color:var(--vcn-accent);">Attached Security Groups</span>
              <span class="color-pill pill-nsg">${sgs.length} Group(s)</span>
            </div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Security Group Name</th><th>Group ID</th></tr></thead>
                <tbody>
                  ${sgs.length ? sgs.map(g => `<tr><td>${escapeHtml(g.group_name)}</td><td><code>${escapeHtml(g.group_id)}</code></td></tr>`).join("") : `<tr><td colspan="2">No security groups attached.</td></tr>`}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      `;
    } else if (curTab === "status") {
      panelHtml = `
        <div class="line-stack">
          <div class="line-section inst-card-compute">
            <div class="line-section-head">
              <span style="color:var(--rt-accent);">EC2 Status Checks &amp; CloudWatch Monitoring</span>
              <span class="color-pill pill-rt">Detailed Monitoring: ${escapeHtml(inst.monitoring_state)}</span>
            </div>
            <div class="line-kv-list">
              ${awsKvRow("Instance State", awsStatePill(inst.state))}
              ${awsKvRow("System Status Check (AWS Hardware)", awsStatePill(inst.system_status))}
              ${awsKvRow("Instance Status Check (OS / Network)", awsStatePill(inst.instance_status))}
              ${awsKvRow("State Transition Reason", escapeHtml(inst.state_reason || "-"))}
            </div>
          </div>
          <div class="line-section inst-card-place">
            <div class="line-section-head">
              <span style="color:var(--comp-accent);">Scheduled Maintenance Events</span>
              <span class="color-pill pill-comp">${evs.length} Event(s)</span>
            </div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Event ID</th><th>Code</th><th>Description</th><th>Not Before</th><th>Not After</th></tr></thead>
                <tbody>
                  ${evs.length ? evs.map(ev => `
                    <tr>
                      <td><code>${escapeHtml(ev.event_id || "-")}</code></td>
                      <td><span class="color-pill pill-sec">${escapeHtml(ev.code)}</span></td>
                      <td>${escapeHtml(ev.description)}</td>
                      <td>${escapeHtml(formatUtc(ev.not_before))}</td>
                      <td>${escapeHtml(formatUtc(ev.not_after))}</td>
                    </tr>
                  `).join("") : `<tr><td colspan="5">No scheduled EC2 events for this instance.</td></tr>`}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      `;
    } else if (curTab === "monitoring") {
      panelHtml = `
        <div class="line-section inst-card-net">
          <div class="line-section-head">
            <span style="color:var(--vcn-accent);">Amazon CloudWatch Telemetry (AWS/EC2 · 60s Live Poll)</span>
            <span class="color-pill pill-vcn">Last Poll: ${inst.metrics_updated_at ? escapeHtml(formatUtc(inst.metrics_updated_at)) : "Pending"}</span>
          </div>
          <div class="line-kv-list">
            ${awsKvRow("CloudWatch Monitoring Tier", escapeHtml(inst.monitoring_state))}
            ${awsKvRow("CPUUtilization (Average)", hasCpu ? `<span class="color-pill pill-vcn">${cpuPct}%</span>` : "-")}
            ${awsKvRow("NetworkIn / NetworkOut (5m Sum)", `${awsFmtBytes(inst.network_in_bytes)} / ${awsFmtBytes(inst.network_out_bytes)}`)}
            ${awsKvRow("DiskReadBytes / DiskWriteBytes", `${awsFmtBytes(inst.disk_read_bytes)} / ${awsFmtBytes(inst.disk_write_bytes)}`)}
            ${awsKvRow("StatusCheckFailed", inst.status_check_failed !== null && inst.status_check_failed !== undefined ? String(inst.status_check_failed) : "-")}
          </div>
        </div>
      `;
    } else if (curTab === "tags") {
      const tagEntries = Object.entries(tags);
      panelHtml = `
        <div class="line-section inst-card-place">
          <div class="line-section-head">
            <span style="color:var(--comp-accent);">EC2 Instance Tags</span>
            <span class="color-pill pill-comp">${tagEntries.length} Tag(s)</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Key</th><th>Value</th></tr></thead>
              <tbody>
                ${tagEntries.length ? tagEntries.map(([k, v]) => `<tr><td><code>${escapeHtml(k)}</code></td><td>${escapeHtml(String(v))}</td></tr>`).join("") : `<tr><td colspan="2">No tags assigned.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>
      `;
    }

    return `
      <div class="vcn-group-card inst-flat-card ${isOpen ? "expanded" : ""}" data-aws-comp-item="${escapeAttr(itemKey)}">
        <button type="button" class="vcn-group-header" onclick="toggleAwsCompItem('${escapeAttr(itemKey)}')">
          <div class="vcn-group-left">
            ${chevronSvg()}
            <span class="icon-badge icon-vcn"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="6" rx="1"/><rect x="3" y="14" width="18" height="6" rx="1"/></svg></span>
            <div>
              <span class="vcn-group-title">${escapeHtml(inst.display_name)}</span>
              <span class="field-hint" style="margin-left:8px;">(${escapeHtml(inst.instance_id)})</span>
            </div>
            <span class="color-pill pill-rt">${escapeHtml(inst.instance_type)}</span>
            ${inst.vcpus ? `<span class="color-pill pill-neutral">${inst.vcpus} vCPU · ${inst.memory_gb ?? "-"} GiB</span>` : ""}
          </div>
          <div class="vcn-group-right">
            <span class="color-pill pill-neutral">${escapeHtml(inst.private_ip)}${inst.public_ip ? ` / ${escapeHtml(inst.public_ip)}` : ""}</span>
            <span class="color-pill pill-vcn">${escapeHtml(inst.vpc_name)}</span>
            <span class="color-pill pill-subnet">${escapeHtml(inst.availability_zone)}</span>
            <span class="color-pill" style="background:rgba(14,165,233,0.12);color:${cpuColor};">CPU ${hasCpu ? `${cpuPct}%` : "-"}</span>
            ${awsStatePill(inst.state)}
          </div>
        </button>
        <div class="vcn-group-body">
          <div class="inner-tabs">
            ${tabBtn("details", "Details", null)}
            ${tabBtn("networking", "Networking", enis.length)}
            ${tabBtn("storage", "Storage", vols.length)}
            ${tabBtn("security", "Security", sgs.length)}
            ${tabBtn("status", "Status Checks", evs.length || null)}
            ${tabBtn("monitoring", "Monitoring", null)}
            ${tabBtn("tags", "Tags", Object.keys(tags).length)}
          </div>
          ${panelHtml}
        </div>
      </div>
    `;
  }).join("");

  return `<div class="vcn-group-list">${cards}</div>`;
}

function renderAwsScheduledEventsView() {
  const items = filterAwsComputeList(awsComputeData.maintenance_events, e => `${e.code} ${e.description} ${e.instance_name}`);
  if (!items.length) return `<div class="empty-state">No EC2 scheduled maintenance events found.</div>`;
  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Instance</th><th>Event Code</th><th>Description</th><th>Not Before</th><th>Not After</th><th>Region</th></tr></thead>
        <tbody>
          ${items.map(e => `
            <tr>
              <td>${escapeHtml(e.instance_name)} <span class="field-hint">(${escapeHtml(e.instance_id)})</span></td>
              <td><span class="color-pill pill-sec">${escapeHtml(e.code)}</span></td>
              <td>${escapeHtml(e.description)}</td>
              <td>${escapeHtml(formatUtc(e.not_before))}</td>
              <td>${escapeHtml(formatUtc(e.not_after))}</td>
              <td>${escapeHtml(e.region)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function renderAwsDedicatedHostsView() {
  const items = filterAwsComputeList(awsComputeData.dedicated_hosts, h => `${h.instance_type} ${h.availability_zone}`);
  if (!items.length) return `<div class="empty-state">No EC2 Dedicated Hosts found in the selected scope.</div>`;
  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Host Name / ID</th><th>Instance Family / Type</th><th>AZ</th><th>vCPUs (Avail / Total)</th><th>Allocated Instances</th><th>Auto Placement</th><th>Host Recovery</th><th>State</th></tr></thead>
        <tbody>
          ${items.map(h => `
            <tr>
              <td>${escapeHtml(h.display_name)}<div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(h.host_id)}</div></td>
              <td><span class="color-pill pill-rt">${escapeHtml(h.instance_type)}</span></td>
              <td>${escapeHtml(h.availability_zone)}</td>
              <td>${h.available_vcpus ?? "-"} / ${h.total_vcpus ?? "-"}</td>
              <td>${h.allocated_instances}</td>
              <td>${escapeHtml(h.auto_placement)}</td>
              <td>${escapeHtml(h.host_recovery)}</td>
              <td>${awsStatePill(h.state)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function renderAwsLaunchTemplatesView() {
  const items = filterAwsComputeList(awsComputeData.launch_templates, lt => `${lt.image_id} ${lt.instance_type} ${lt.created_by}`);
  if (!items.length) return `<div class="empty-state">No EC2 Launch Templates found in the selected scope.</div>`;
  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Launch Template Name</th><th>ID</th><th>Versions (Default / Latest)</th><th>Instance Type</th><th>AMI ID</th><th>Key Pair</th><th>Created By</th><th>Region</th></tr></thead>
        <tbody>
          ${items.map(lt => `
            <tr>
              <td>${escapeHtml(lt.display_name)}</td>
              <td><code>${escapeHtml(lt.launch_template_id)}</code></td>
              <td>v${lt.default_version ?? "-"} / v${lt.latest_version ?? "-"}</td>
              <td><span class="color-pill pill-rt">${escapeHtml(lt.instance_type)}</span></td>
              <td><code>${escapeHtml(lt.image_id)}</code></td>
              <td>${escapeHtml(lt.key_name)}</td>
              <td style="font-size:12px;">${escapeHtml(lt.created_by)}</td>
              <td>${escapeHtml(lt.region)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function renderAwsAsgView() {
  const items = filterAwsComputeList(awsComputeData.auto_scaling_groups, g => `${g.launch_template} ${(g.availability_zones || []).join(" ")}`);
  if (!items.length) return `<div class="empty-state">No EC2 Auto Scaling Groups found in the selected scope.</div>`;
  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Auto Scaling Group</th><th>Capacity (Min / Desired / Max)</th><th>InService / Total</th><th>Launch Template / Config</th><th>Health Check</th><th>Availability Zones</th><th>Region</th><th>Status</th></tr></thead>
        <tbody>
          ${items.map(g => `
            <tr>
              <td>${escapeHtml(g.display_name)}</td>
              <td><span class="color-pill pill-vcn">${g.min_size} / ${g.desired_capacity} / ${g.max_size}</span></td>
              <td>${g.in_service_count} / ${g.total_instances}</td>
              <td>${escapeHtml(g.launch_template)}</td>
              <td>${escapeHtml(g.health_check_type)} (${g.health_check_grace_period}s)</td>
              <td>${escapeHtml((g.availability_zones || []).join(", ") || "-")}</td>
              <td>${escapeHtml(g.region)}</td>
              <td>${awsStatePill(g.status)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function renderAwsPlacementGroupsView() {
  const items = filterAwsComputeList(awsComputeData.placement_groups, p => `${p.strategy} ${p.spread_level}`);
  if (!items.length) return `<div class="empty-state">No EC2 Placement Groups found in the selected scope.</div>`;
  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Group Name</th><th>Group ID</th><th>Strategy</th><th>Partitions</th><th>Spread Level</th><th>Region</th><th>State</th></tr></thead>
        <tbody>
          ${items.map(p => `
            <tr>
              <td>${escapeHtml(p.display_name)}</td>
              <td><code>${escapeHtml(p.group_id)}</code></td>
              <td><span class="color-pill pill-comp">${escapeHtml(p.strategy)}</span></td>
              <td>${p.partition_count ?? "-"}</td>
              <td>${escapeHtml(p.spread_level)}</td>
              <td>${escapeHtml(p.region)}</td>
              <td>${awsStatePill(p.state)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function renderAwsCapacityReservationsView() {
  const items = filterAwsComputeList(awsComputeData.capacity_reservations, c => `${c.instance_type} ${c.availability_zone} ${c.instance_platform}`);
  if (!items.length) return `<div class="empty-state">No EC2 Capacity Reservations found in the selected scope.</div>`;
  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Reservation</th><th>Instance Type</th><th>Platform</th><th>AZ</th><th>Available / Total</th><th>Tenancy</th><th>Match Criteria</th><th>Region</th><th>State</th></tr></thead>
        <tbody>
          ${items.map(c => `
            <tr>
              <td>${escapeHtml(c.display_name)}<div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(c.capacity_reservation_id)}</div></td>
              <td><span class="color-pill pill-rt">${escapeHtml(c.instance_type)}</span></td>
              <td>${escapeHtml(c.instance_platform)}</td>
              <td>${escapeHtml(c.availability_zone)}</td>
              <td><span class="color-pill pill-subnet">${c.available_count} / ${c.total_count}</span></td>
              <td>${escapeHtml(c.tenancy)}</td>
              <td>${escapeHtml(c.match_criteria)}</td>
              <td>${escapeHtml(c.region)}</td>
              <td>${awsStatePill(c.state)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function renderAwsAmisAndKeyPairsView() {
  const amis = filterAwsComputeList(awsComputeData.amis, a => `${a.platform_details} ${a.architecture} ${a.description}`);
  const kps = filterAwsComputeList(awsComputeData.key_pairs, k => `${k.key_type} ${k.fingerprint}`);

  const amiSection = `
    <div class="line-section inst-card-image" style="margin-bottom:14px;">
      <div class="line-section-head">
        <span style="color:var(--subnet-accent);">Owned Amazon Machine Images (AMIs)</span>
        <span class="color-pill pill-subnet">${amis.length} AMI(s)</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>AMI Name</th><th>AMI ID</th><th>Platform</th><th>Arch / Root</th><th>Visibility</th><th>Created</th><th>Region</th><th>State</th></tr></thead>
          <tbody>
            ${amis.length ? amis.map(a => `
              <tr>
                <td>${escapeHtml(a.display_name)}</td>
                <td><code>${escapeHtml(a.image_id)}</code></td>
                <td>${escapeHtml(a.platform_details)}</td>
                <td>${escapeHtml(a.architecture)} / ${escapeHtml(a.root_device_type)}</td>
                <td>${a.public ? "Public" : "Private"}</td>
                <td>${escapeHtml(formatUtc(a.creation_date))}</td>
                <td>${escapeHtml(a.region)}</td>
                <td>${awsStatePill(a.state)}</td>
              </tr>
            `).join("") : `<tr><td colspan="8" style="color:var(--text-muted);">No owned AMIs found in the selected scope.</td></tr>`}
          </tbody>
        </table>
      </div>
    </div>
  `;

  const kpSection = `
    <div class="line-section inst-card-compute">
      <div class="line-section-head">
        <span style="color:var(--rt-accent);">EC2 Key Pairs</span>
        <span class="color-pill pill-rt">${kps.length} Key Pair(s)</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Key Name</th><th>Key Pair ID</th><th>Type</th><th>Fingerprint</th><th>Created</th><th>Region</th></tr></thead>
          <tbody>
            ${kps.length ? kps.map(k => `
              <tr>
                <td>${escapeHtml(k.display_name)}</td>
                <td><code>${escapeHtml(k.key_pair_id)}</code></td>
                <td><span class="color-pill pill-neutral">${escapeHtml(k.key_type)}</span></td>
                <td style="font-size:12px;"><code>${escapeHtml(k.fingerprint)}</code></td>
                <td>${escapeHtml(formatUtc(k.create_time))}</td>
                <td>${escapeHtml(k.region)}</td>
              </tr>
            `).join("") : `<tr><td colspan="6" style="color:var(--text-muted);">No EC2 Key Pairs found in the selected scope.</td></tr>`}
          </tbody>
        </table>
      </div>
    </div>
  `;

  return `${amiSection}${kpSection}`;
}
