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
if (activeAwsCompTab === "launch_templates") activeAwsCompTab = "launch_configurations";
let activeAwsStorageTab = sessionStorage.getItem("nmon_aws_storage_tab") || "volumes";
let activeAwsLbTab = sessionStorage.getItem("nmon_aws_lb_tab") || "load_balancers";

const AWS_COMPUTE_TABS = [
  { id: "instances", label: "Instances" },
  { id: "reserved_instances", label: "Reserved Instances" },
  { id: "amis", label: "AMIs" },
  { id: "elastic_ips", label: "Elastic IPs" },
  { id: "network_interfaces", label: "Network Interfaces" },
  { id: "launch_configurations", label: "Launch Configurations" },
  { id: "auto_scaling_groups", label: "Auto Scaling Groups" },
  { id: "maintenance_events", label: "Scheduled Events" },
  { id: "dedicated_hosts", label: "Dedicated Hosts" },
  { id: "placement_groups", label: "Placement Groups" },
  { id: "capacity_reservations", label: "Capacity Reservations" }
];

const AWS_STORAGE_TABS = [
  { id: "volumes", label: "Volumes" },
  { id: "snapshots", label: "Snapshots" },
  { id: "lifecycle_policies", label: "Lifecycle Manager" }
];

const AWS_LB_TABS = [
  { id: "load_balancers", label: "Load Balancers" },
  { id: "target_groups", label: "Target Groups" },
  { id: "trust_stores", label: "Trust Stores" }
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
let awsSubnetFilter = "ALL";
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
    instances: 0, instances_running: 0, reserved_instances: 0, amis: 0,
    elastic_ips: 0, network_interfaces: 0, launch_configurations: 0, launch_templates: 0,
    auto_scaling_groups: 0, maintenance_events: 0, dedicated_hosts: 0,
    placement_groups: 0, capacity_reservations: 0, key_pairs: 0
  },
  sync_info: { last_sync_at: null, next_sync_at: null, sync_interval_minutes: 60, last_error: "", account_results: [] },
  instances: [],
  reserved_instances: [],
  amis: [],
  elastic_ips: [],
  network_interfaces: [],
  launch_configurations: [],
  launch_templates: [],
  auto_scaling_groups: [],
  maintenance_events: [],
  dedicated_hosts: [],
  placement_groups: [],
  capacity_reservations: [],
  key_pairs: []
};
let awsCompAccountFilter = "ALL";
let awsCompRegionFilter = "ALL";
let awsCompVpcFilter = "ALL";
let awsCompSubnetFilter = "ALL";
let awsCompStateFilter = "ALL";
let awsCompSearchFilter = "";
let awsCompIsSyncing = false;
let expandedAwsCompItems = new Set();
let awsCompInnerTab = {};

let awsStorageData = {
  summary: { volumes: 0, volumes_total_gb: 0, snapshots: 0, lifecycle_policies: 0 },
  sync_info: { last_sync_at: null, next_sync_at: null, sync_interval_minutes: 60, last_error: "", account_results: [] },
  volumes: [],
  snapshots: [],
  lifecycle_policies: []
};
let awsStorageAccountFilter = "ALL";
let awsStorageRegionFilter = "ALL";
let awsStorageSearchFilter = "";
let awsStorageIsSyncing = false;

let awsLbData = {
  summary: { load_balancers: 0, target_groups: 0, trust_stores: 0, healthy_targets: 0, unhealthy_targets: 0 },
  sync_info: { last_sync_at: null, next_sync_at: null, sync_interval_minutes: 60, last_error: "", account_results: [] },
  load_balancers: [],
  target_groups: [],
  trust_stores: []
};
let awsLbAccountFilter = "ALL";
let awsLbRegionFilter = "ALL";
let awsLbVpcFilter = "ALL";
let awsLbSubnetFilter = "ALL";
let awsLbSearchFilter = "";
let awsLbIsSyncing = false;
let expandedAwsLbItems = new Set();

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
    const validIds = new Set((awsAccounts || []).map(a => a.id));
    if (awsAccountFilter !== "ALL" && !validIds.has(awsAccountFilter)) {
      awsAccountFilter = "ALL"; awsRegionFilter = "ALL"; awsVpcFilter = "ALL";
    }
    if (awsCompAccountFilter !== "ALL" && !validIds.has(awsCompAccountFilter)) {
      awsCompAccountFilter = "ALL"; awsCompRegionFilter = "ALL"; awsCompVpcFilter = "ALL";
    }
    if (awsStorageAccountFilter !== "ALL" && !validIds.has(awsStorageAccountFilter)) {
      awsStorageAccountFilter = "ALL"; awsStorageRegionFilter = "ALL";
    }
    if (awsLbAccountFilter !== "ALL" && !validIds.has(awsLbAccountFilter)) {
      awsLbAccountFilter = "ALL"; awsLbRegionFilter = "ALL";
    }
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
      const mainEl = document.querySelector(".main-container") || document.getElementById("mainContent");
      const prevScroll = mainEl ? mainEl.scrollTop : 0;
      const bodyEl = document.getElementById("awsCompTabBody");
      if (bodyEl && document.activeElement?.id !== "awsCompSearchBox") {
        renderAwsComputeBodyOnly(false);
      } else if (!bodyEl) {
        renderPage(false);
      }
      if (mainEl) {
        const prevBehav = mainEl.style.scrollBehavior;
        mainEl.style.scrollBehavior = "auto";
        mainEl.scrollTop = prevScroll;
        mainEl.style.scrollBehavior = prevBehav;
      }
    } else if (currentPage === "Dashboard") {
      renderPage(false);
    }
  }
}

if (!window._awsCompLiveTimer) {
  window._awsCompLiveTimer = setInterval(() => {
    if (
      typeof activeCloudProvider !== "undefined" &&
      activeCloudProvider === "AWS" &&
      typeof currentPage !== "undefined" &&
      currentPage === "Instances" &&
      !awsCompIsSyncing &&
      !document.hidden &&
      document.activeElement?.tagName !== "INPUT"
    ) {
      fetchAwsComputeData(true);
    }
  }, 30000);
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

async function fetchAwsStorageData(shouldRender = true) {
  try {
    const res = await fetch(`${API_BASE}/aws/storage`);
    if (res.ok) awsStorageData = await res.json();
  } catch (err) {
    // Handled cleanly in UI banner
  }
  if (shouldRender && activeCloudProvider === "AWS" && (currentPage === "Storage" || currentPage === "Dashboard")) {
    renderPage(false);
  }
}

async function syncAwsStorageNow() {
  if (awsStorageIsSyncing) return;
  awsStorageIsSyncing = true;
  awsApiError = "";
  renderPage(false);
  try {
    const res = await fetch(`${API_BASE}/aws/storage/sync`, { method: "POST" });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `AWS Storage sync failed (${res.status})`);
    }
    awsStorageData = await res.json();
    await fetchAwsAccounts(false);
  } catch (err) {
    awsApiError = err.message || "Failed to sync AWS Storage resources.";
  } finally {
    awsStorageIsSyncing = false;
    renderPage(false);
  }
}

async function fetchAwsLbData(shouldRender = true) {
  try {
    const res = await fetch(`${API_BASE}/aws/load-balancing`);
    if (res.ok) awsLbData = await res.json();
  } catch (err) {
    // Handled cleanly in UI banner
  }
  if (shouldRender && activeCloudProvider === "AWS" && (currentPage === "Load Balancing" || currentPage === "Dashboard")) {
    renderPage(false);
  }
}

async function syncAwsLbNow() {
  if (awsLbIsSyncing) return;
  awsLbIsSyncing = true;
  awsApiError = "";
  renderPage(false);
  try {
    const res = await fetch(`${API_BASE}/aws/load-balancing/sync`, { method: "POST" });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `AWS Load Balancing sync failed (${res.status})`);
    }
    awsLbData = await res.json();
    await fetchAwsAccounts(false);
  } catch (err) {
    awsApiError = err.message || "Failed to sync AWS Load Balancing resources.";
  } finally {
    awsLbIsSyncing = false;
    renderPage(false);
  }
}

async function syncAwsAllNow() {
  await Promise.all([syncAwsVpcNow(), syncAwsComputeNow(), syncAwsStorageNow(), syncAwsLbNow(), syncAwsDbNow(), syncAwsCcNow()]);
}

if (!window._awsDashLiveTimer) {
  window._awsDashLiveTimer = setInterval(() => {
    if (
      typeof activeCloudProvider !== "undefined" &&
      activeCloudProvider === "AWS" &&
      typeof currentPage !== "undefined" &&
      currentPage === "Dashboard" &&
      !document.hidden &&
      !awsIsSyncing && !awsCompIsSyncing
    ) {
      Promise.all([
        fetchAwsVpcData(false),
        fetchAwsComputeData(false),
        fetchAwsStorageData(false),
        fetchAwsLbData(false),
        fetchAwsDbData(false),
        fetchAwsCcData(false)
      ]).then(() => {
        if (activeCloudProvider === "AWS" && currentPage === "Dashboard") renderPage(false);
      });
    }
  }, 30000);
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
    awsSubnetFilter = "ALL";
  } else if (kind === "region") {
    awsRegionFilter = value;
    awsVpcFilter = "ALL";
    awsSubnetFilter = "ALL";
  } else if (kind === "vpc") {
    awsVpcFilter = value;
    awsSubnetFilter = "ALL";
  } else if (kind === "subnet") {
    awsSubnetFilter = value;
  }
  renderAwsNetworkingControlsAndBody(false);
}

function buildAwsGraphicDropdown(id, kind, selectedValue, options, dotColor) {
  const active = options.find(o => o.value === selectedValue) || options[0] || { label: "All", color: dotColor };
  const optsHtml = options.map(opt => `
    <button type="button" class="graphic-option ${opt.value === selectedValue ? "selected" : ""}" onclick="selectAwsFilter('${kind}', '${escapeAttr(opt.value)}')">
      <span class="dot-indicator" style="background-color:${opt.color || dotColor};"></span>
      <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(opt.label)}</span>
      ${opt.value === selectedValue ? `<span style="margin-left:auto;color:var(--accent);">&#10003;</span>` : ""}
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
      await Promise.all([fetchAwsAccounts(false), fetchAwsVpcData(false), fetchAwsComputeData(false), fetchAwsStorageData(false), fetchAwsLbData(false), fetchAwsDbData(false), fetchAwsCcData(false)]);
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
    await Promise.all([fetchAwsAccounts(false), fetchAwsVpcData(false), fetchAwsComputeData(false), fetchAwsStorageData(false), fetchAwsLbData(false), fetchAwsDbData(false)]);
    renderPage(false);
  } catch (err) {
    awsApiError = "Failed to toggle AWS account status.";
    renderPage(false);
  }
}

async function syncSingleAwsAccount(id, btn) {
  if (!id) return;
  const origTxt = btn ? btn.textContent : "Sync";
  if (btn) { btn.disabled = true; btn.textContent = "Syncing..."; }
  try {
    const res = await fetch(`${API_BASE}/aws/accounts/${encodeURIComponent(id)}/sync`, { method: "POST" });
    const d = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(d.detail || "AWS account sync failed");
    await Promise.allSettled([fetchAwsAccounts(false), fetchAwsVpcData(false), fetchAwsComputeData(false), fetchAwsStorageData(false), fetchAwsLbData(false), fetchAwsDbData(false), fetchAwsCcData(false)]);
    renderPage(false);
    if (typeof showFwToast === "function") showFwToast("AWS account synced across all modules");
  } catch (err) {
    awsApiError = err.message || "AWS account sync failed";
    renderPage(false);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = origTxt; }
  }
}

async function deleteAwsAccount(id) {
  if (!confirm("Delete this AWS account configuration?")) return;
  try {
    const res = await fetch(`${API_BASE}/aws/accounts/${encodeURIComponent(id)}`, { method: "DELETE" });
    if (!res.ok) throw new Error("Delete failed");
    if (awsAccountFilter === id) { awsAccountFilter = "ALL"; awsRegionFilter = "ALL"; awsVpcFilter = "ALL"; }
    if (awsCompAccountFilter === id) { awsCompAccountFilter = "ALL"; awsCompRegionFilter = "ALL"; awsCompVpcFilter = "ALL"; }
    if (awsStorageAccountFilter === id) { awsStorageAccountFilter = "ALL"; awsStorageRegionFilter = "ALL"; }
    if (awsLbAccountFilter === id) { awsLbAccountFilter = "ALL"; awsLbRegionFilter = "ALL"; }
    await Promise.all([fetchAwsAccounts(false), fetchAwsVpcData(false), fetchAwsComputeData(false), fetchAwsStorageData(false), fetchAwsLbData(false), fetchAwsDbData(false)]);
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
            <button class="btn-primary" style="padding:5px 11px;" onclick="syncSingleAwsAccount('${escapeAttr(a.id)}', this)" ${!a.enabled ? "disabled" : ""}>Sync</button>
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
  if (segGrp) {
    segGrp.style.display = "block";
    segGrp.classList.toggle("has-selection", hasSlice);
  }
  const orbit = document.getElementById("awsDashRotatorOrbit");
  if (orbit) orbit.style.display = hasSlice ? "block" : "none";
  document.querySelectorAll(".aws-dash-rotator-seg").forEach(el => {
    el.style.display = "block";
  });
  awsDashRotatorHover(idx);
}

function clearAwsDashRotatorPreview() {
  awsDashPinnedIdx = -1;
  const segGrp = document.getElementById("awsDashRotSegGroup");
  if (segGrp) {
    segGrp.style.display = "block";
    segGrp.classList.remove("has-selection");
  }
  const orbit = document.getElementById("awsDashRotatorOrbit");
  if (orbit) orbit.style.display = "none";
  awsDashRotatorLeave();
}

let awsDashAccountFilter = "ALL";
let awsDashVpcFilter = "ALL";
let awsDashSubnetFilter = "ALL";

function selectAwsDashFilter(kind, value) {
  closeAllDropdowns();
  if (kind === "account") {
    awsDashAccountFilter = value;
    awsDashVpcFilter = "ALL";
    awsDashSubnetFilter = "ALL";
  } else if (kind === "vpc") {
    awsDashVpcFilter = value;
    awsDashSubnetFilter = "ALL";
  } else if (kind === "subnet") {
    awsDashSubnetFilter = value;
  }
  renderPage(false);
}

function getAwsDashScoped() {
  if (awsAccounts.length > 0 && (awsDashAccountFilter === "ALL" || !awsAccounts.some(a => (a.account_id || a.id) === awsDashAccountFilter || a.id === awsDashAccountFilter))) {
    awsDashAccountFilter = awsAccounts[0].account_id || awsAccounts[0].id;
  }
  const subObj = awsDashSubnetFilter !== "ALL"
    ? (awsVpcData.subnets || []).find(s => s.subnet_id === awsDashSubnetFilter)
    : null;
  const matchAcct = x => !awsDashAccountFilter || awsDashAccountFilter === "ALL" || _awsMatchesAccount(x, awsDashAccountFilter);
  const vpcs = (awsVpcData.vpcs || []).filter(v => matchAcct(v) && (awsDashVpcFilter === "ALL" || v.vpc_id === awsDashVpcFilter) && (!subObj || v.vpc_id === subObj.vpc_id));
  const subnets = (awsVpcData.subnets || []).filter(s => matchAcct(s) && (awsDashVpcFilter === "ALL" || s.vpc_id === awsDashVpcFilter) && (!subObj || s.subnet_id === subObj.subnet_id));
  const rts = (awsVpcData.route_tables || []).filter(r => matchAcct(r) && (awsDashVpcFilter === "ALL" || r.vpc_id === awsDashVpcFilter) && (!subObj || (r.associations || []).some(a => a.subnet_id === subObj.subnet_id)));
  const sgs = (awsVpcData.security_groups || []).filter(g => matchAcct(g) && (awsDashVpcFilter === "ALL" || g.vpc_id === awsDashVpcFilter));
  const nacls = (awsVpcData.network_acls || []).filter(n => matchAcct(n) && (awsDashVpcFilter === "ALL" || n.vpc_id === awsDashVpcFilter) && (!subObj || (n.associations || []).some(a => a.subnet_id === subObj.subnet_id)));
  const gws = (awsVpcData.gateways || []).filter(g => matchAcct(g) && (awsDashVpcFilter === "ALL" || !g.vpc_id || g.vpc_id === awsDashVpcFilter));
  const eps = (awsVpcData.endpoints || []).filter(e => matchAcct(e) && (awsDashVpcFilter === "ALL" || e.vpc_id === awsDashVpcFilter) && (!subObj || (e.subnet_ids || []).includes(subObj.subnet_id)));
  const insts = (awsComputeData.instances || []).filter(i => matchAcct(i) && (awsDashVpcFilter === "ALL" || i.vpc_id === awsDashVpcFilter) && (!subObj || i.subnet_id === subObj.subnet_id));
  return { vpcs, subnets, rts, sgs, nacls, gws, eps, insts, subObj };
}

function buildAwsDashboardInventory() {
  const { vpcs, subnets, rts, sgs, nacls, gws, eps, insts } = getAwsDashScoped();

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

  const instRun = insts.filter(i => String(i.state || "").toLowerCase() === "running").length;
  const instStop = insts.filter(i => ["stopped", "terminated", "shutting-down"].includes(String(i.state || "").toLowerCase())).length;
  const instWarn = Math.max(0, insts.length - instRun - instStop);

  const pubSubnets = subnets.filter(s => s.subnet_access === "Public").length;
  const privSubnets = subnets.length - pubSubnets;

  const lts = awsComputeData.launch_configurations || awsComputeData.launch_templates || [];
  const asgs = awsComputeData.auto_scaling_groups || [];
  const hosts = awsComputeData.dedicated_hosts || [];
  const capRes = awsComputeData.capacity_reservations || [];
  const pgs = awsComputeData.placement_groups || [];
  const amis = awsComputeData.amis || [];
  const ris = awsComputeData.reserved_instances || [];
  const eips = awsComputeData.elastic_ips || [];
  const enis = awsComputeData.network_interfaces || [];
  const kps = awsComputeData.key_pairs || [];

  const compExtrasTotal = lts.length + asgs.length + hosts.length + capRes.length + pgs.length + amis.length + ris.length + eips.length + enis.length + kps.length;
  const secTotal = sgs.length + nacls.length;
  const gwEpTotal = gws.length + eps.length;

  const vols = awsStorageData.volumes || [];
  const snaps = awsStorageData.snapshots || [];
  const dlms = awsStorageData.lifecycle_policies || [];
  const awsStorTotal = vols.length + snaps.length + dlms.length;

  const lbs = awsLbData.load_balancers || [];
  const tgs = awsLbData.target_groups || [];
  const tss = awsLbData.trust_stores || [];
  const awsLbTotal = lbs.length + tgs.length + tss.length;

  const snmpTargets = (typeof snmpData !== "undefined" && snmpData.targets) ? snmpData.targets : [];
  const snmpHealthy = snmpTargets.filter(t => t.status === "Healthy").length;
  const snmpWarn = snmpTargets.filter(t => t.status === "Warning").length;
  const snmpCrit = snmpTargets.filter(t => t.status === "Critical" || t.status === "Down").length;

  const fws = (typeof fwDevices !== "undefined" ? fwDevices : []) || [];
  const fwUp = fws.filter(f => ["online", "healthy"].includes(String(f.status || "").toLowerCase())).length;
  const fwDown = Math.max(0, fws.length - fwUp);

  return [
    {
      id: "AwsVpc", label: "Networking (AWS)", page: "Networking", count: netTotal, color: "#0284c7",
      pill: "pill-vcn", summary: netTotal ? `${vpcs.length} VPC · ${subnets.length} Sub · ${gws.length} GW` : "No VPC resources",
      statusBadges: [
        { text: `${vpcs.length} VPC`, cls: "pill-vcn" },
        { text: `${subnets.length} Subnet`, cls: "pill-subnet" },
        { text: `${gws.length + eps.length} GW/EP`, cls: "pill-gw" }
      ]
    },
    {
      id: "AwsInstances", label: "EC2 Instances", page: "Instances", count: insts.length, color: "#7c3aed",
      pill: "pill-rt", summary: insts.length ? `${instRun} Running · ${instStop} Stopped${instWarn ? ` · ${instWarn} Pending` : ""}` : "No EC2 instances",
      statusBadges: [
        { text: `${instRun} Running`, cls: "status-pill status-enabled" },
        { text: `${instStop} Stopped`, cls: "status-pill status-error" },
        ...(instWarn ? [{ text: `${instWarn} Pending`, cls: "status-pill status-warning" }] : [])
      ]
    },
    {
      id: "AwsSubnets", label: "VPC Subnets", page: "Networking", tab: "subnets", count: subnets.length, color: "#059669",
      pill: "pill-subnet", summary: subnets.length ? `${pubSubnets} Public · ${privSubnets} Private` : "No subnets",
      statusBadges: [
        { text: `${pubSubnets} Public`, cls: "status-pill status-enabled" },
        { text: `${privSubnets} Private`, cls: "color-pill pill-neutral" }
      ]
    },
    {
      id: "AwsSecurity", label: "Security & NACLs", page: "Networking", tab: "security_groups", count: secTotal, color: "#e11d48",
      pill: "pill-nsg", summary: `${sgs.length} SG · ${nacls.length} NACL`,
      statusBadges: [
        { text: `${sgs.length} SG`, cls: "color-pill pill-nsg" },
        { text: `${nacls.length} NACL`, cls: "color-pill pill-sec" }
      ]
    },
    {
      id: "AwsGateways", label: "Gateways & Endpoints", page: "Networking", tab: "gateways", count: gwEpTotal, color: "#0d9488",
      pill: "pill-gw", summary: `${gws.length} GW · ${eps.length} Endpoint`,
      statusBadges: [
        { text: `${gws.length} GW`, cls: "color-pill pill-gw" },
        { text: `${eps.length} Endpoint`, cls: "color-pill pill-vcn" }
      ]
    },
    {
      id: "AwsComputeExtras", label: "Launch Cfg, ASG & Net", page: "Instances", tab: "launch_configurations", count: compExtrasTotal, color: "#6366f1",
      pill: "pill-sec",
      summary: `${(awsComputeData.launch_configurations || lts || []).length} LC · ${asgs.length} ASG · ${(awsComputeData.elastic_ips || []).length} EIP · ${(awsComputeData.network_interfaces || []).length} ENI`,
      statusBadges: [
        { text: `${(awsComputeData.launch_configurations || lts || []).length} LC`, cls: "color-pill pill-rt" },
        { text: `${asgs.length} ASG`, cls: "color-pill pill-vcn" },
        { text: `${(awsComputeData.reserved_instances || []).length} RI · ${(awsComputeData.elastic_ips || []).length} EIP`, cls: "color-pill pill-subnet" }
      ]
    },
    {
      id: "AwsStorage", label: "Storage Resources", page: "Storage",
      count: (awsStorageData.volumes || []).length + (awsStorageData.snapshots || []).length + (awsStorageData.lifecycle_policies || []).length,
      color: "#d97706", pill: "pill-subnet",
      summary: `${(awsStorageData.volumes || []).length} Vol · ${(awsStorageData.snapshots || []).length} Snap · ${(awsStorageData.lifecycle_policies || []).length} DLM`,
      statusBadges: [
        { text: `${(awsStorageData.volumes || []).length} Vol`, cls: "color-pill pill-subnet" },
        { text: `${(awsStorageData.snapshots || []).length} Snap`, cls: "color-pill pill-vcn" },
        { text: `${(awsStorageData.lifecycle_policies || []).length} DLM`, cls: "color-pill pill-gw" }
      ]
    },
    {
      id: "AwsLb", label: "Load Balancers", page: "Load Balancing",
      count: (awsLbData.load_balancers || []).length + (awsLbData.target_groups || []).length + (awsLbData.trust_stores || []).length,
      color: "#0891b2", pill: "pill-vcn",
      summary: `${(awsLbData.load_balancers || []).length} LB · ${(awsLbData.target_groups || []).length} TG · ${(awsLbData.trust_stores || []).length} Trust`,
      statusBadges: [
        { text: `${(awsLbData.load_balancers || []).length} LB`, cls: "color-pill pill-vcn" },
        { text: `${(awsLbData.target_groups || []).length} TG`, cls: "color-pill pill-rt" },
        { text: `${(awsLbData.trust_stores || []).length} Trust`, cls: "color-pill pill-sec" }
      ]
    },
    {
      id: "AwsDatabases", label: "Databases (RDS & Aurora)", page: "Databases",
      count: (awsDbData.db_clusters || []).length + (awsDbData.db_instances || []).length + (awsDbData.db_cluster_snapshots || []).length + (awsDbData.db_snapshots || []).length,
      color: "#9333ea", pill: "pill-nsg",
      summary: `${(awsDbData.db_clusters || []).length} Cluster · ${(awsDbData.db_instances || []).length} DB · ${(awsDbData.db_cluster_snapshots || []).length + (awsDbData.db_snapshots || []).length} Snap`,
      statusBadges: [
        { text: `${(awsDbData.db_clusters || []).length} Cluster`, cls: "color-pill pill-nsg" },
        { text: `${(awsDbData.db_instances || []).length} DB`, cls: "color-pill pill-vcn" },
        { text: `${(awsDbData.db_cluster_snapshots || []).length + (awsDbData.db_snapshots || []).length} Snap`, cls: "color-pill pill-rt" }
      ]
    },
    {
      id: "AwsConnectivity", label: "Customer Connectivity", page: "Customer Connectivity",
      count: (awsCcData.customer_gateways || []).length + (awsCcData.vpn_gateways || []).length + (awsCcData.vpn_concentrators || []).length + (awsCcData.vpn_connections || []).length + (awsCcData.client_vpn_endpoints || []).length + (awsCcData.transit_gateways || []).length + (awsCcData.tgw_attachments || []).length + (awsCcData.tgw_route_tables || []).length,
      color: "#2563eb", pill: "pill-gw",
      summary: `${(awsCcData.vpn_connections || []).length} VPN (${awsCcData.summary?.vpn_tunnels_up || 0}/${awsCcData.summary?.vpn_tunnels_total || 0} UP) · ${(awsCcData.transit_gateways || []).length} TGW`,
      statusBadges: [
        { text: `${(awsCcData.vpn_connections || []).length} VPN`, cls: "color-pill pill-vcn" },
        { text: `${(awsCcData.customer_gateways || []).length} CGW · ${(awsCcData.vpn_gateways || []).length} VGW`, cls: "color-pill pill-subnet" },
        { text: `${(awsCcData.transit_gateways || []).length} TGW`, cls: "color-pill pill-nsg" }
      ]
    },
    {
      id: "SNMP", label: "SNMP Monitor", page: "SNMP", count: snmpTargets.length, color: "#16a34a",
      pill: "pill-comp", summary: `${snmpHealthy} Healthy · ${snmpWarn} Warn · ${snmpCrit} Down`,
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
          ${vSubs.length ? `<div style="font-size:12.5px;color:var(--text-primary);"><span style="color:var(--text-muted);">Subnets:</span> ${vSubs.map(s => escapeHtml(s.display_name)).join(", ")}</div>` : ""}
          ${vGws.length ? `<div style="font-size:12.5px;color:var(--text-primary);"><span style="color:var(--text-muted);">Gateways:</span> ${vGws.map(g => `${escapeHtml(g.display_name)} [${escapeHtml(g.gateway_type)}]`).join(", ")}</div>` : ""}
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
    const lcfgs = awsComputeData.launch_configurations || awsComputeData.launch_templates || [];
    const rows = [
      { k: "Launch Configurations", v: lcfgs.length },
      { k: "Auto Scaling Groups", v: (awsComputeData.auto_scaling_groups || []).length },
      { k: "Reserved Instances", v: (awsComputeData.reserved_instances || []).length },
      { k: "Elastic IPs", v: (awsComputeData.elastic_ips || []).length },
      { k: "Network Interfaces", v: (awsComputeData.network_interfaces || []).length },
      { k: "Dedicated Hosts", v: (awsComputeData.dedicated_hosts || []).length },
      { k: "Capacity Reservations", v: (awsComputeData.capacity_reservations || []).length },
      { k: "Placement Groups", v: (awsComputeData.placement_groups || []).length },
      { k: "Owned AMIs", v: (awsComputeData.amis || []).length },
      { k: "EC2 Key Pairs", v: (awsComputeData.key_pairs || []).length }
    ];
    bodyHtml = `<div class="line-kv-list">${rows.map(r => `<div class="line-kv-row"><span class="line-kv-label">${escapeHtml(r.k)}</span><span class="line-kv-val">${r.v} item(s)</span></div>`).join("")}</div>`;
  } else if (item.id === "AwsStorage") {
    const vols = awsStorageData.volumes || [];
    const snaps = awsStorageData.snapshots || [];
    const dlms = awsStorageData.lifecycle_policies || [];
    bodyHtml = `
      <div class="line-kv-list">
        <div class="line-kv-row"><span class="line-kv-label">EBS Volumes</span><span class="line-kv-val">${vols.length} volume(s) (${awsStorageData.summary?.volumes_total_gb || 0} GiB)</span></div>
        <div class="line-kv-row"><span class="line-kv-label">EBS Snapshots</span><span class="line-kv-val">${snaps.length} snapshot(s)</span></div>
        <div class="line-kv-row"><span class="line-kv-label">Lifecycle Manager Policies</span><span class="line-kv-val">${dlms.length} policy(s)</span></div>
      </div>
    `;
  } else if (item.id === "AwsLb") {
    const lbs = awsLbData.load_balancers || [];
    const tgs = awsLbData.target_groups || [];
    const tss = awsLbData.trust_stores || [];
    bodyHtml = (lbs.length || tgs.length || tss.length) ? `
      <div class="table-wrap"><table>
        <thead><tr><th>Resource</th><th>Type / Protocol</th><th>DNS / Target Health</th><th>Region</th><th>State</th></tr></thead>
        <tbody>
          ${lbs.map(lb => `<tr><td>${escapeHtml(lb.display_name)}</td><td><span class="color-pill pill-vcn">${escapeHtml(lb.lb_type)} (${escapeHtml(lb.scheme)})</span></td><td><code>${escapeHtml(lb.dns_name)}</code></td><td>${escapeHtml(lb.region)}</td><td>${awsStatePill(lb.state)}</td></tr>`).join("")}
          ${tgs.map(tg => `<tr><td>${escapeHtml(tg.display_name)}</td><td><span class="color-pill pill-subnet">Target Group (${escapeHtml(tg.protocol)}:${tg.port ?? "-"})</span></td><td>${tg.healthy_targets} Healthy / ${tg.unhealthy_targets} Unhealthy</td><td>${escapeHtml(tg.region)}</td><td><span class="color-pill pill-neutral">${tg.total_targets} target(s)</span></td></tr>`).join("")}
          ${tss.map(ts => `<tr><td>${escapeHtml(ts.display_name)}</td><td><span class="color-pill pill-sec">Trust Store</span></td><td>${ts.number_of_ca_certificates} CA Cert(s) · ${ts.total_revoked_entries} Revoked</td><td>${escapeHtml(ts.region)}</td><td>${awsStatePill(ts.status)}</td></tr>`).join("")}
        </tbody>
      </table></div>
    ` : `<div style="font-size:13px;color:var(--text-muted);">No Load Balancers, Target Groups, or Trust Stores synced yet.</div>`;
  } else if (item.id === "AwsDatabases") {
    const dbs = awsDbData.db_instances || [];
    const cls = awsDbData.db_clusters || [];
    const snaps = (awsDbData.db_cluster_snapshots || []).concat(awsDbData.db_snapshots || []);
    bodyHtml = (dbs.length || cls.length || snaps.length) ? `
      <div class="table-wrap"><table>
        <thead><tr><th>DB Identifier</th><th>Role</th><th>Engine</th><th>Size</th><th>CPU / Activity</th><th>Status</th></tr></thead>
        <tbody>
          ${dbs.map(d => `<tr><td><strong>${escapeHtml(d.db_identifier)}</strong></td><td>${_awsDbRolePill(d.role)}</td><td>${_awsDbEngineLabel(d.engine, d.engine_version)}</td><td>${escapeHtml(d.size_display || d.db_instance_class || "-")}</td><td>${d.cpu_percent !== null && d.cpu_percent !== undefined ? `${d.cpu_percent}%` : "-"} / ${d.current_activity ?? "-"} conn</td><td>${awsStatePill(d.status)}</td></tr>`).join("")}
        </tbody>
      </table></div>
    ` : `<div style="font-size:13px;color:var(--text-muted);">No AWS RDS or Aurora databases synced yet.</div>`;
  } else if (item.id === "AwsConnectivity") {
    const vpns = awsCcData.vpn_connections || [];
    const tgws = awsCcData.transit_gateways || [];
    const cgws = awsCcData.customer_gateways || [];
    const vgws = awsCcData.vpn_gateways || [];
    bodyHtml = (vpns.length || tgws.length || cgws.length || vgws.length) ? `
      <div class="table-wrap"><table>
        <thead><tr><th>Resource</th><th>Type</th><th>Details</th><th>Region</th><th>State</th></tr></thead>
        <tbody>
          ${vpns.map(v => `<tr><td><strong>${escapeHtml(v.display_name)}</strong></td><td><span class="color-pill pill-vcn">Site-to-Site VPN</span></td><td>${v.tunnels_up}/${v.tunnels_total} Tunnels UP · ${escapeHtml(v.customer_gateway_id)}</td><td>${escapeHtml(v.region)}</td><td>${awsStatePill(v.state)}</td></tr>`).join("")}
          ${tgws.map(t => `<tr><td><strong>${escapeHtml(t.display_name)}</strong></td><td><span class="color-pill pill-nsg">Transit Gateway</span></td><td>ASN ${escapeHtml(String(t.amazon_side_asn ?? "-"))}</td><td>${escapeHtml(t.region)}</td><td>${awsStatePill(t.state)}</td></tr>`).join("")}
          ${cgws.map(c => `<tr><td><strong>${escapeHtml(c.display_name)}</strong></td><td><span class="color-pill pill-subnet">Customer Gateway</span></td><td>${escapeHtml(c.ip_address)} (ASN ${escapeHtml(c.bgp_asn || "-")})</td><td>${escapeHtml(c.region)}</td><td>${awsStatePill(c.state)}</td></tr>`).join("")}
          ${vgws.map(g => `<tr><td><strong>${escapeHtml(g.display_name)}</strong></td><td><span class="color-pill pill-gw">Virtual Private GW</span></td><td>ASN ${escapeHtml(String(g.amazon_side_asn ?? "-"))}</td><td>${escapeHtml(g.region)}</td><td>${awsStatePill(g.state)}</td></tr>`).join("")}
        </tbody>
      </table></div>
    ` : `<div style="font-size:13px;color:var(--text-muted);">No AWS VPN or Transit Gateway resources synced yet.</div>`;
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
      <span style="font-size:15px;font-weight:400;color:${item.color};">${escapeHtml(item.label)}</span>
      <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
        ${badgesHtml}
        <button type="button" class="btn-secondary" style="padding:3px 9px;font-size:12.5px;font-weight:400;" onclick="event.stopPropagation(); dashOpenPage('${escapeAttr(item.page)}', '${escapeAttr(item.tab || "")}')">Open Module →</button>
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

let awsDashHoverTimer = null;
function awsDashCancelKpiHoverTimer() {
  if (awsDashHoverTimer) {
    clearTimeout(awsDashHoverTimer);
    awsDashHoverTimer = null;
  }
}

function awsDashHoverKpi(catId) {
  awsDashCancelKpiHoverTimer();
  awsDashHoverTimer = setTimeout(() => {
    awsDashHoverTimer = null;
    const panel = document.getElementById("awsDashHoverPanel");
    if (!panel) return;
    panel.style.display = "grid";
    document.querySelectorAll("#awsDashInteractiveZone .dash-kpi-card[data-kpi-id]").forEach(el => {
      const isMatch = el.getAttribute("data-kpi-id") === catId;
      el.style.borderColor = isMatch ? (el.getAttribute("data-kpi-color") || "var(--accent)") : "";
      el.style.boxShadow = isMatch ? "0 4px 14px rgba(15,23,42,0.08)" : "";
    });
    const detailBox = document.getElementById("awsDashRotDetailBox");
    const segGrp = document.getElementById("awsDashRotSegGroup");
    const orbit = document.getElementById("awsDashRotatorOrbit");
    const orbitDot = document.getElementById("awsDashRotatorOrbitDot");
    const cVal = document.getElementById("awsDashRotCenterVal");
    const cLbl = document.getElementById("awsDashRotCenterLbl");
    const cSub = document.getElementById("awsDashRotCenterSub");

    if (catId === "ALL") {
      awsDashHoveredIdx = -1;
      const total = awsDashRotatorItems.reduce((a, b) => a + b.count, 0);
      if (segGrp) segGrp.classList.remove("has-selection");
      document.querySelectorAll(".aws-dash-rotator-seg").forEach(el => el.classList.remove("active"));
      if (orbit) orbit.style.display = "none";
      if (cVal) { cVal.textContent = String(total); cVal.style.color = "#0284c7"; }
      if (cLbl) cLbl.textContent = "Total Live Resources";
      if (cSub) cSub.textContent = `${awsDashRotatorItems.length} Modules`;
      if (detailBox) {
        detailBox.innerHTML = `
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;">
            <span style="font-size:17.3px;font-weight:400;color:#0284c7;">All Onboarded AWS Modules (${awsDashRotatorItems.length})</span>
            <span class="color-pill pill-vcn">${total} Total Resources</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Module</th><th>Resources</th><th>Share</th><th>Summary</th></tr></thead>
              <tbody>
                ${awsDashRotatorItems.map(it => `
                  <tr style="cursor:pointer;" onclick="dashOpenPage('${escapeAttr(it.page)}', '${escapeAttr(it.tab || "")}')">
                    <td><span style="display:inline-flex;align-items:center;gap:6px;"><span style="width:8px;height:8px;border-radius:50%;background:${it.color};display:inline-block;"></span>${escapeHtml(it.label)}</span></td>
                    <td>${it.count}</td>
                    <td>${it.pct}%</td>
                    <td style="color:var(--text-muted);">${escapeHtml(it.summary)}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        `;
      }
      return;
    }

    const idx = awsDashRotatorItems.findIndex(it => it.id === catId);
    if (idx < 0) return;
    awsDashHoveredIdx = idx;
    const item = awsDashRotatorItems[idx];
    const hasSlice = !!(item && item.count > 0);
    if (segGrp) segGrp.classList.toggle("has-selection", hasSlice);
    document.querySelectorAll(".aws-dash-rotator-seg").forEach(el => el.classList.toggle("active", Number(el.getAttribute("data-idx")) === idx));
    if (orbit) {
      orbit.style.display = hasSlice ? "block" : "none";
      if (hasSlice && item.midDeg !== undefined) orbit.style.transform = `rotate(${item.midDeg}deg)`;
    }
    if (orbitDot) orbitDot.setAttribute("fill", item.color);
    if (cVal) { cVal.textContent = String(item.count); cVal.style.color = item.color; }
    if (cLbl) cLbl.textContent = item.label;
    if (cSub) cSub.textContent = `${item.pct}% of resources`;
    if (detailBox) detailBox.innerHTML = renderAwsDashDetailHtml(item);
  }, 50);
}

function awsDashClearKpiHover() {
  awsDashCancelKpiHoverTimer();
  awsDashHoveredIdx = -1;
  const panel = document.getElementById("awsDashHoverPanel");
  if (panel) panel.style.display = "none";
  document.querySelectorAll("#awsDashInteractiveZone .dash-kpi-card[data-kpi-id]").forEach(el => {
    el.style.borderColor = "";
    el.style.boxShadow = "";
  });
}

function renderAwsDashboard(container, stageClass) {
  const s = awsVpcData.summary || {};
  const cs = awsComputeData.summary || {};
  const dashScoped = getAwsDashScoped();
  const vpcs = dashScoped.vpcs;
  const subnets = dashScoped.subnets;
  const ec2Insts = dashScoped.insts;
  const ec2Run = ec2Insts.filter(i => String(i.state || "").toLowerCase() === "running").length;
  const ec2Stopped = ec2Insts.filter(i => ["stopped", "terminated", "shutting-down"].includes(String(i.state || "").toLowerCase())).length;
  const pubSubnets = subnets.filter(x => x.subnet_access === "Public").length;
  const privSubnets = subnets.length - pubSubnets;
  const syncInfo = awsVpcData.sync_info || {};

  const items = buildAwsDashboardInventory();
  const total = items.reduce((a, b) => a + b.count, 0);
  if (awsDashPinnedIdx >= items.length) awsDashPinnedIdx = -1;

  let startDeg = -90;
  const cx = 130, cy = 130, r = 78;
  const circ = 2 * Math.PI * r;
  const nonZeroCnt = items.filter(x => x.count > 0).length;
  const segGap = nonZeroCnt > 1 ? 2.5 : 0;
  awsDashRotatorItems = items.map(it => {
    const frac = total > 0 ? it.count / total : 0;
    const pct = Math.round(frac * 1000) / 10;
    const sweepDeg = frac * 360;
    const midDeg = startDeg + sweepDeg / 2;
    const rawLen = frac * circ;
    const dashLen = nonZeroCnt > 1 ? Math.max(2, rawLen - segGap) : circ;
    const rotDeg = startDeg;
    startDeg += sweepDeg;
    return { ...it, pct, dashLen, rotDeg, midDeg };
  });

  const segsSvg = awsDashRotatorItems.map((it, idx) => it.count > 0 ? `
    <g transform="rotate(${it.rotDeg} ${cx} ${cy})">
      <circle class="dash-rotator-seg aws-dash-rotator-seg ${idx === awsDashPinnedIdx ? "active" : ""}" data-idx="${idx}" cx="${cx}" cy="${cy}" r="${r}" fill="none"
        stroke="${it.color}" stroke-width="22"
        stroke-dasharray="${it.dashLen} ${circ}" />
    </g>
  ` : "").join("");

  const legendHtml = awsDashRotatorItems.map((it, idx) => `
    <div class="dash-legend-row aws-dash-legend-row ${idx === awsDashPinnedIdx ? "active" : ""}" onmouseenter="selectAwsDashCategory(${idx})" onclick="selectAwsDashCategory(${idx})">
      <div style="display:flex;align-items:flex-start;gap:8px;min-width:0;flex:1;">
        <span style="width:10px;height:10px;border-radius:50%;background:${it.color};flex-shrink:0;margin-top:4px;"></span>
        <div style="min-width:0;flex:1;">
          <div style="font-size:13.5px;font-weight:400;color:var(--text-primary);line-height:1.3;word-break:break-word;">${escapeHtml(it.label)}</div>
          <div style="font-size:11.5px;font-weight:400;color:var(--text-muted);line-height:1.35;margin-top:2px;letter-spacing:-0.01em;">${escapeHtml(it.summary)}</div>
        </div>
      </div>
      <div style="display:flex;align-items:center;gap:5px;flex-shrink:0;">
        <span class="color-pill ${it.pill}" style="font-size:11.5px;padding:2px 8px;">${it.count}</span>
        <span style="font-size:12px;color:var(--text-muted);min-width:36px;text-align:right;">${it.pct}%</span>
      </div>
    </div>
  `).join("");

  const activeItem = awsDashPinnedIdx >= 0 ? awsDashRotatorItems[awsDashPinnedIdx] : null;
  const defaultDetail = activeItem
    ? renderAwsDashDetailHtml(activeItem)
    : `<div class="empty-state" style="padding:12px 10px;font-size:13px;font-weight:400;">Hover or click any category in Dynamic Resource Breakdown &amp; Live Inspector to view live AWS details and rotate the chart.</div>`;

  const snmpTgts = (typeof snmpData !== "undefined" && snmpData.targets) ? snmpData.targets : [];
  const snmpLive = snmpTgts.filter(t => t.status === "Healthy").length;
  const snmpWarn = snmpTgts.filter(t => t.status === "Warning").length;
  const snmpCrit = snmpTgts.filter(t => t.status === "Critical" || t.status === "Down").length;
  const fws = (typeof fwDevices !== "undefined" ? fwDevices : []) || [];
  const fwOnline = fws.filter(f => ["online", "healthy"].includes(String(f.status || "").toLowerCase())).length;
  const fwCrit = Math.max(0, fws.length - fwOnline);

  const anySyncing = awsIsSyncing || awsCompIsSyncing || awsDbIsSyncing || awsCcIsSyncing;
  const emptyNotice = awsAccounts.length === 0
    ? `<div class="empty-state">No AWS account configured yet. Click <strong>+ Add AWS Account</strong> or the AWS card above to authenticate and sync live Amazon VPC &amp; EC2 resources.</div>`
    : (total === 0
      ? `<div class="empty-state">AWS Account authenticated. Click <strong>Sync AWS Now</strong> to fetch live VPC and EC2 Compute resources from AWS.</div>`
      : "");

  container.innerHTML = `
    <div class="${stageClass} line-stack">
      <div class="sync-bar">
        <div class="sync-meta">
          <span class="sync-chip"><span class="dot-indicator" style="background:#10b981;"></span>Last Sync: ${escapeHtml(formatUtc(syncInfo.last_sync_at || awsComputeData.sync_info?.last_sync_at))}</span>
        </div>
        <div class="sync-controls">
          ${buildAwsScopedDropdown("awsDashAcct", "selectAwsDashFilter", "account", awsDashAccountFilter, awsAccounts.length > 0 ? awsAccounts.map(a => ({ value: a.account_id || a.id, label: a.account_label || a.account_id || "AWS Account", color: "#ff9900" })) : [{ value: "ALL", label: "No AWS Account", color: "#64748b" }], "#ff9900")}
        </div>
      </div>

      <div id="awsDashInteractiveZone" onmouseleave="awsDashClearKpiHover()" style="display:flex;flex-direction:column;gap:12px;">
      <div class="dash-kpi-grid">
        <div class="fw-kpi-card dash-kpi-card" data-kpi-id="ALL" data-kpi-color="#0284c7" onmouseenter="awsDashHoverKpi('ALL')" onmouseleave="awsDashCancelKpiHoverTimer()">
          <span class="dash-mini-ring">${renderDashMiniRotator(total, 0, 0, "#0284c7", total, "total")}</span>
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label">Total Live Resources</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:4px;">
              <span class="lb-kpi-value">${total}</span>
              <span class="color-pill pill-vcn">${awsDashRotatorItems.length} Modules</span>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card dash-kpi-card" data-kpi-id="AwsVpc" data-kpi-color="#0284c7" onmouseenter="awsDashHoverKpi('AwsVpc')" onmouseleave="awsDashCancelKpiHoverTimer()" onclick="dashOpenPage('Networking')">
          <span class="dash-mini-ring">${renderDashMiniRotator(vpcs.length, 0, 0, "#0284c7", vpcs.length, "network")}</span>
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label">Amazon VPCs</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:4px;">
              <span class="lb-kpi-value">${vpcs.length}</span>
              <span class="color-pill pill-vcn">${subnets.length} Sub · ${gwsLenSafe()} GW</span>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card dash-kpi-card" data-kpi-id="AwsInstances" data-kpi-color="#7c3aed" onmouseenter="awsDashHoverKpi('AwsInstances')" onmouseleave="awsDashCancelKpiHoverTimer()" onclick="dashOpenPage('Instances')">
          <span class="dash-mini-ring">${renderDashMiniRotator(ec2Run, 0, ec2Stopped, "#16a34a", ec2Insts.length, "compute")}</span>
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label">EC2 Compute Instances</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:4px;">
              <span class="lb-kpi-value">${ec2Insts.length}</span>
              <div style="display:flex;gap:3px;"><span class="status-pill status-enabled">${ec2Run} Run</span><span class="status-pill status-error">${ec2Stopped} Stop</span></div>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card dash-kpi-card" data-kpi-id="AwsSubnets" data-kpi-color="#059669" onmouseenter="awsDashHoverKpi('AwsSubnets')" onmouseleave="awsDashCancelKpiHoverTimer()" onclick="dashOpenPage('Networking')">
          <span class="dash-mini-ring">${renderDashMiniRotator(subnets.length, 0, 0, "#059669", subnets.length, "network")}</span>
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label">VPC Subnets</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:4px;">
              <span class="lb-kpi-value">${subnets.length}</span>
              <span class="color-pill pill-subnet">${pubSubnets} Pub · ${privSubnets} Priv</span>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card dash-kpi-card" data-kpi-id="AwsSecurity" data-kpi-color="#e11d48" onmouseenter="awsDashHoverKpi('AwsSecurity')" onmouseleave="awsDashCancelKpiHoverTimer()" onclick="dashOpenPage('Networking')">
          <span class="dash-mini-ring">${renderDashMiniRotator((s.security_groups || 0) + (s.network_acls || 0), 0, 0, "#e11d48", (s.security_groups || 0) + (s.network_acls || 0), "ipsec")}</span>
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label">Security Groups &amp; NACLs</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:4px;">
              <span class="lb-kpi-value">${(s.security_groups || 0) + (s.network_acls || 0)}</span>
              <span class="color-pill pill-nsg">${s.security_groups || 0} SG · ${s.network_acls || 0} NACL</span>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card dash-kpi-card" data-kpi-id="AwsComputeExtras" data-kpi-color="#6366f1" onmouseenter="awsDashHoverKpi('AwsComputeExtras')" onmouseleave="awsDashCancelKpiHoverTimer()" onclick="dashOpenPage('Instances')">
          <span class="dash-mini-ring">${renderDashMiniRotator((cs.launch_configurations ?? cs.launch_templates ?? 0) + (cs.auto_scaling_groups || 0), 0, 0, "#8b5cf6", (cs.launch_configurations ?? cs.launch_templates ?? 0) + (cs.auto_scaling_groups || 0), "fastconnect")}</span>
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label">Launch Configs &amp; ASGs</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:4px;">
              <span class="lb-kpi-value">${(cs.launch_configurations ?? cs.launch_templates ?? 0) + (cs.auto_scaling_groups || 0)}</span>
              <span class="color-pill pill-rt">${cs.launch_configurations ?? cs.launch_templates ?? 0} LC · ${cs.auto_scaling_groups || 0} ASG</span>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card dash-kpi-card" data-kpi-id="AwsStorage" data-kpi-color="#d97706" onmouseenter="awsDashHoverKpi('AwsStorage')" onmouseleave="awsDashCancelKpiHoverTimer()" onclick="dashOpenPage('Storage')">
          <span class="dash-mini-ring">${renderDashMiniRotator((awsStorageData.volumes || []).length + (awsStorageData.snapshots || []).length + (awsStorageData.lifecycle_policies || []).length, 0, 0, "#d97706", (awsStorageData.volumes || []).length + (awsStorageData.snapshots || []).length + (awsStorageData.lifecycle_policies || []).length, "storage")}</span>
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label">EBS Storage &amp; DLM</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:4px;">
              <span class="lb-kpi-value">${(awsStorageData.volumes || []).length}</span>
              <span class="color-pill pill-sec">${(awsStorageData.snapshots || []).length} Snap · ${(awsStorageData.lifecycle_policies || []).length} DLM</span>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card dash-kpi-card" data-kpi-id="AwsLb" data-kpi-color="#0891b2" onmouseenter="awsDashHoverKpi('AwsLb')" onmouseleave="awsDashCancelKpiHoverTimer()" onclick="dashOpenPage('Load Balancing')">
          <span class="dash-mini-ring">${renderDashMiniRotator((awsLbData.load_balancers || []).length + (awsLbData.target_groups || []).length + (awsLbData.trust_stores || []).length, 0, 0, "#0d9488", (awsLbData.load_balancers || []).length + (awsLbData.target_groups || []).length + (awsLbData.trust_stores || []).length, "lb")}</span>
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label">ELB, Targets &amp; Trust</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:4px;">
              <span class="lb-kpi-value">${(awsLbData.load_balancers || []).length}</span>
              <span class="color-pill pill-subnet">${(awsLbData.target_groups || []).length} TG · ${(awsLbData.trust_stores || []).length} TS</span>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card dash-kpi-card" data-kpi-id="AwsDatabases" data-kpi-color="#9333ea" onmouseenter="awsDashHoverKpi('AwsDatabases')" onmouseleave="awsDashCancelKpiHoverTimer()" onclick="dashOpenPage('Databases')">
          <span class="dash-mini-ring">${renderDashMiniRotator((awsDbData.db_instances || []).length, 0, 0, "#9333ea", (awsDbData.db_clusters || []).length + (awsDbData.db_instances || []).length, "compute")}</span>
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label">RDS &amp; Aurora DBs</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:4px;">
              <span class="lb-kpi-value">${(awsDbData.db_instances || []).length}</span>
              <span class="color-pill pill-nsg">${(awsDbData.db_clusters || []).length} Cl · ${(awsDbData.db_cluster_snapshots || []).length + (awsDbData.db_snapshots || []).length} Snap</span>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card dash-kpi-card" data-kpi-id="AwsConnectivity" data-kpi-color="#2563eb" onmouseenter="awsDashHoverKpi('AwsConnectivity')" onmouseleave="awsDashCancelKpiHoverTimer()" onclick="dashOpenPage('Customer Connectivity')">
          <span class="dash-mini-ring">${renderDashMiniRotator((awsCcData.summary?.vpn_tunnels_up || 0), 0, Math.max(0, (awsCcData.summary?.vpn_tunnels_total || 0) - (awsCcData.summary?.vpn_tunnels_up || 0)), "#2563eb", (awsCcData.vpn_connections || []).length + (awsCcData.transit_gateways || []).length, "ipsec")}</span>
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label">VPN &amp; Transit GW</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:4px;">
              <span class="lb-kpi-value">${(awsCcData.vpn_connections || []).length + (awsCcData.transit_gateways || []).length}</span>
              <span class="color-pill pill-vcn">${(awsCcData.vpn_connections || []).length} VPN · ${(awsCcData.transit_gateways || []).length} TGW</span>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card dash-kpi-card" data-kpi-id="SNMP" data-kpi-color="#16a34a" onmouseenter="awsDashHoverKpi('SNMP')" onmouseleave="awsDashCancelKpiHoverTimer()" onclick="dashOpenPage('SNMP')">
          <span class="dash-mini-ring">${renderDashMiniRotator(snmpLive, snmpWarn, snmpCrit, "#16a34a", snmpTgts.length, "snmp")}</span>
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label">SNMP Endpoints</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:4px;">
              <span class="lb-kpi-value">${snmpTgts.length}</span>
              <div style="display:flex;gap:3px;"><span class="status-pill status-enabled">${snmpLive} Live</span>${snmpWarn ? `<span class="status-pill status-warning">${snmpWarn} Warn</span>` : ""}<span class="status-pill status-error">${snmpCrit} Down</span></div>
            </div>
          </div>
        </div>
        <div class="fw-kpi-card dash-kpi-card" data-kpi-id="Firewalls" data-kpi-color="#ea580c" onmouseenter="awsDashHoverKpi('Firewalls')" onmouseleave="awsDashCancelKpiHoverTimer()" onclick="dashOpenPage('Firewalls')">
          <span class="dash-mini-ring">${renderDashMiniRotator(fwOnline, 0, fwCrit, "#ea580c", fws.length, "firewall")}</span>
          <div style="min-width:0;flex:1;">
            <div class="lb-kpi-label">Firewalls</div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:4px;">
              <span class="lb-kpi-value">${fws.length}</span>
              <div style="display:flex;gap:3px;"><span class="status-pill status-enabled">${fwOnline} Live</span><span class="status-pill status-error">${fwCrit} Down</span></div>
            </div>
          </div>
        </div>
      </div>

      ${emptyNotice}

      <div id="awsDashHoverPanel" class="dash-rotator-layout oci-db-panel-anim" style="display:none;">
        <div class="dash-rotator-card">
          <div style="font-size:16.1px;font-weight:400;color:var(--text-primary);margin-bottom:4px;">Live Resource Distribution Rotator (AWS)</div>
          <div class="dash-rotator-svg-wrap">
            <svg width="210" height="210" viewBox="0 0 260 260">
              <circle cx="130" cy="130" r="78" fill="none" stroke="var(--bg-subtle)" stroke-width="22" />
              <circle cx="130" cy="130" r="61" fill="none" stroke="var(--border-color)" stroke-width="1" stroke-dasharray="3 3" opacity="0.65" />
              <g class="dash-rotator-orbit" id="awsDashRotatorOrbit" style="display:none;">
                <circle cx="130" cy="130" r="109" fill="none" stroke="var(--border-color)" stroke-width="1.5" stroke-dasharray="5 5" opacity="0.8" />
                <circle id="awsDashRotatorOrbitDot" cx="239" cy="130" r="5" fill="#94a3b8" stroke="var(--bg-surface)" stroke-width="1.5" />
              </g>
              <g id="awsDashRotSegGroup" style="display:block;">
                ${segsSvg}
              </g>
            </svg>
            <div class="dash-rotator-center">
              <div id="awsDashRotCenterVal" style="font-size:27.6px;font-weight:400;color:var(--text-muted);line-height:1.1;">-</div>
              <div id="awsDashRotCenterLbl" style="font-size:13.8px;font-weight:400;color:var(--text-primary);margin-top:2px;">Resource</div>
              <div id="awsDashRotCenterSub" style="font-size:12.7px;font-weight:400;color:var(--text-muted);">Details</div>
            </div>
          </div>
          <div style="font-size:13.2px;color:var(--text-muted);margin-top:4px;text-align:center;">Click any top card to open module</div>
        </div>

        <div class="fw-panel-card" style="margin-bottom:0;padding:12px 14px;display:flex;flex-direction:column;gap:8px;">
          <div id="awsDashRotDetailBox" class="fw-subcard" style="padding:10px 12px;overflow-x:auto;"></div>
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
            <span class="dot-indicator" style="background-color:#10b981;"></span>
            Last Sync: ${escapeHtml(formatUtc(syncInfo.last_sync_at))}
          </span>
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

function _awsMatchesAccount(item, acctFilter) {
  if (!acctFilter || acctFilter === "ALL") return true;
  if (item.account_db_id === acctFilter || item.account_id === acctFilter) return true;
  const matchedAcct = (typeof awsAccounts !== "undefined" ? awsAccounts : []).find(a => a.id === acctFilter || a.account_id === acctFilter);
  if (matchedAcct) {
    return item.account_db_id === matchedAcct.id || item.account_id === matchedAcct.account_id;
  }
  return false;
}

function getAwsScopedVpcs() {
  return (awsVpcData.vpcs || []).filter(v => {
    if (!_awsMatchesAccount(v, awsAccountFilter)) return false;
    if (awsRegionFilter !== "ALL" && v.region !== awsRegionFilter) return false;
    return true;
  });
}

function filterAwsResourceList(items, extraFn) {
  const q = awsSearchFilter.trim().toLowerCase();
  const subObj = awsSubnetFilter !== "ALL"
    ? (awsVpcData.subnets || []).find(s => s.subnet_id === awsSubnetFilter)
    : null;
  return (items || []).filter(item => {
    if (!_awsMatchesAccount(item, awsAccountFilter)) return false;
    if (awsRegionFilter !== "ALL" && item.region !== awsRegionFilter) return false;
    if (awsVpcFilter !== "ALL" && item.vpc_id !== awsVpcFilter && item.id !== awsVpcFilter) return false;
    if (subObj) {
      if (item.vpc_id && !item.subnet_id && item.cidr_block && item.is_default !== undefined) {
        if (item.vpc_id !== subObj.vpc_id) return false;
      } else if (item.subnet_id && item.availability_zone && item.cidr_block) {
        if (item.subnet_id !== subObj.subnet_id) return false;
      } else if (item.associations !== undefined && item.routes !== undefined) {
        const assocSubs = (item.associations || []).map(a => a.subnet_id).filter(Boolean);
        if (assocSubs.length ? !assocSubs.includes(subObj.subnet_id) : item.vpc_id !== subObj.vpc_id) return false;
      } else if (item.network_acl_id !== undefined) {
        const naclSubs = (item.associations || []).map(a => a.subnet_id).filter(Boolean);
        if (naclSubs.length ? !naclSubs.includes(subObj.subnet_id) : item.vpc_id !== subObj.vpc_id) return false;
      } else if (item.vpc_endpoint_id !== undefined) {
        const epSubs = item.subnet_ids || [];
        if (epSubs.length ? !epSubs.includes(subObj.subnet_id) : item.vpc_id !== subObj.vpc_id) return false;
      } else if (item.vpc_id && item.vpc_id !== subObj.vpc_id) {
        return false;
      }
    }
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
      <button type="button" class="btn-primary" onclick="syncAwsVpcNow()" ${awsIsSyncing ? "disabled" : ""}>${awsIsSyncing ? "Syncing..." : "Sync Networking"}</button>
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
        ${typeof tabIconSvg==="function"?tabIconSvg(tab.id):""}<span>${escapeHtml(tab.label)}</span>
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
      const scopedSubnets = (awsVpcData.subnets || []).filter(s => {
        if (!_awsMatchesAccount(s, awsAccountFilter)) return false;
        if (awsRegionFilter !== "ALL" && s.region !== awsRegionFilter) return false;
        if (awsVpcFilter !== "ALL" && s.vpc_id !== awsVpcFilter) return false;
        return true;
      });
      const subnetOpts = [
        { value: "ALL", label: "All Subnets", color: "#0f766e" },
        ...scopedSubnets.map(s => ({ value: s.subnet_id, label: s.display_name || s.subnet_id, color: "#0f766e" }))
      ];
      toolbarEl.innerHTML = `
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          ${buildAwsGraphicDropdown("awsVpcScope", "vpc", awsVpcFilter, vpcOpts, "#ff9900")}
          ${buildAwsGraphicDropdown("awsSubnetScope", "subnet", awsSubnetFilter, subnetOpts, "#0f766e")}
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
  const isGood = ["running", "available", "active", "ok", "inservice", "enabled", "up", "attached", "associated", "healthy", "issued"].includes(lower);
  const isWarn = ["pending", "stopping", "initializing", "insufficient-data", "modifying", "creating", "backing-up", "rebooting", "starting", "restarting"].includes(lower);
  const isBad = ["down", "stopped", "terminated", "deleting", "deleted", "failed", "error", "unhealthy", "detached", "disassociated", "disabled"].includes(lower);
  const cls = isGood ? "status-enabled" : (isWarn ? "status-warning" : (isBad ? "status-error" : "status-disabled"));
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
    awsCompSubnetFilter = "ALL";
  } else if (kind === "region") {
    awsCompRegionFilter = value;
    awsCompVpcFilter = "ALL";
    awsCompSubnetFilter = "ALL";
  } else if (kind === "vpc") {
    awsCompVpcFilter = value;
    awsCompSubnetFilter = "ALL";
  } else if (kind === "subnet") {
    awsCompSubnetFilter = value;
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
      <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(opt.label)}</span>
      ${opt.value === selectedValue ? `<span style="margin-left:auto;color:var(--accent);">&#10003;</span>` : ""}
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
            <span class="dot-indicator" style="background-color:#10b981;"></span>
            Last Sync: ${escapeHtml(formatUtc(syncInfo.last_sync_at))}
          </span>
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
      ...(awsComputeData.reserved_instances || []),
      ...(awsComputeData.elastic_ips || []),
      ...(awsComputeData.network_interfaces || []),
      ...(awsComputeData.launch_configurations || awsComputeData.launch_templates || []),
      ...(awsComputeData.auto_scaling_groups || []),
      ...(awsComputeData.dedicated_hosts || []),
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
      <button type="button" class="btn-primary" onclick="syncAwsComputeNow()" ${awsCompIsSyncing ? "disabled" : ""}>${awsCompIsSyncing ? "Syncing..." : "Sync Instances"}</button>
    `;
  }

  const tabsEl = document.getElementById("awsCompTabsBar");
  if (tabsEl) {
    const lcList = awsComputeData.launch_configurations || awsComputeData.launch_templates || [];
    const cntMap = {
      instances: summary.instances || 0,
      reserved_instances: summary.reserved_instances ?? (awsComputeData.reserved_instances || []).length,
      amis: (summary.amis || 0) + (summary.key_pairs || 0),
      elastic_ips: summary.elastic_ips ?? (awsComputeData.elastic_ips || []).length,
      network_interfaces: summary.network_interfaces ?? (awsComputeData.network_interfaces || []).length,
      launch_configurations: summary.launch_configurations ?? summary.launch_templates ?? lcList.length,
      auto_scaling_groups: summary.auto_scaling_groups || 0,
      maintenance_events: summary.maintenance_events || 0,
      dedicated_hosts: summary.dedicated_hosts || 0,
      placement_groups: summary.placement_groups || 0,
      capacity_reservations: summary.capacity_reservations || 0
    };
    tabsEl.innerHTML = AWS_COMPUTE_TABS.map(tab => `
      <button type="button" class="net-tab ${activeAwsCompTab === tab.id ? "active" : ""}" onclick="setAwsCompTab('${tab.id}')">
        ${typeof tabIconSvg==="function"?tabIconSvg(tab.id):""}<span>${escapeHtml(tab.label)}</span>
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
        if (!_awsMatchesAccount(x, awsCompAccountFilter)) return false;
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
      const subIds = Array.from(new Set(
        scopedInsts
          .filter(x => awsCompVpcFilter === "ALL" || x.vpc_id === awsCompVpcFilter)
          .map(x => x.subnet_id)
          .filter(Boolean)
      )).sort();
      const subnetOpts = [
        { value: "ALL", label: "All Subnets", color: "#0f766e" },
        ...subIds.map(sid => {
          const sample = scopedInsts.find(x => x.subnet_id === sid);
          const lbl = sample && sample.subnet_name && sample.subnet_name !== sid ? `${sample.subnet_name} (${sid})` : sid;
          return { value: sid, label: lbl, color: "#0f766e" };
        })
      ];
      const states = Array.from(new Set(scopedInsts.map(x => x.state).filter(Boolean))).sort();
      const stateOpts = [
        { value: "ALL", label: "All States", color: "#16a34a" },
        ...states.map(s => ({ value: s, label: s, color: s === "running" ? "#16a34a" : "#64748b" }))
      ];

      toolbarEl.innerHTML = `
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          ${activeAwsCompTab === "instances" ? buildAwsCompDropdown("awsCompVpc", "vpc", awsCompVpcFilter, vpcOpts, "#ff9900") : ""}
          ${activeAwsCompTab === "instances" ? buildAwsCompDropdown("awsCompSub", "subnet", awsCompSubnetFilter, subnetOpts, "#0f766e") : ""}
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
    if (!_awsMatchesAccount(item, awsCompAccountFilter)) return false;
    if (awsCompRegionFilter !== "ALL" && item.region !== awsCompRegionFilter) return false;
    if (activeAwsCompTab === "instances" && awsCompVpcFilter !== "ALL" && item.vpc_id !== awsCompVpcFilter) return false;
    if (activeAwsCompTab === "instances" && awsCompSubnetFilter !== "ALL" && item.subnet_id !== awsCompSubnetFilter) return false;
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
  else if (activeAwsCompTab === "reserved_instances") html = renderAwsReservedInstancesView();
  else if (activeAwsCompTab === "amis") html = renderAwsAmisAndKeyPairsView();
  else if (activeAwsCompTab === "elastic_ips") html = renderAwsElasticIpsView();
  else if (activeAwsCompTab === "network_interfaces") html = renderAwsNetworkInterfacesView();
  else if (activeAwsCompTab === "launch_configurations" || activeAwsCompTab === "launch_templates") html = renderAwsLaunchConfigurationsView();
  else if (activeAwsCompTab === "auto_scaling_groups") html = renderAwsAsgView();
  else if (activeAwsCompTab === "maintenance_events") html = renderAwsScheduledEventsView();
  else if (activeAwsCompTab === "dedicated_hosts") html = renderAwsDedicatedHostsView();
  else if (activeAwsCompTab === "placement_groups") html = renderAwsPlacementGroupsView();
  else if (activeAwsCompTab === "capacity_reservations") html = renderAwsCapacityReservationsView();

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
    const hasMem = inst.memory_percent !== null && inst.memory_percent !== undefined;
    const cpuPct = hasCpu ? Math.max(0, Math.min(100, Number(inst.cpu_percent) || 0)) : 0;
    const memPct = hasMem ? Math.max(0, Math.min(100, Number(inst.memory_percent) || 0)) : 0;
    const cpuColor = !hasCpu ? "#94a3b8" : (cpuPct >= 85 ? "#dc2626" : (cpuPct >= 65 ? "#d97706" : "#0ea5e9"));
    const memColor = !hasMem ? "#94a3b8" : (memPct >= 85 ? "#dc2626" : (memPct >= 65 ? "#d97706" : "#8b5cf6"));

    // Resolve enriched Security Groups and attached Subnet Network ACLs (NACLs) from awsVpcData
    const allVpcSgs = awsVpcData.security_groups || [];
    const allVpcSubnets = awsVpcData.subnets || [];
    const allVpcNacls = awsVpcData.network_acls || [];
    const findSgObj = g => allVpcSgs.find(x =>
      x.group_id === g.group_id &&
      (!inst.account_id || x.account_id === inst.account_id) &&
      (!inst.region || x.region === inst.region)
    ) || g;
    const instSgs = sgs.map(findSgObj);
    const findSubnetNacl = sid => {
      if (!sid || sid === "-") return null;
      const sub = allVpcSubnets.find(x =>
        x.subnet_id === sid &&
        (!inst.account_id || x.account_id === inst.account_id) &&
        (!inst.region || x.region === inst.region)
      );
      if (!sub || !sub.network_acl_id || sub.network_acl_id === "-") return null;
      return allVpcNacls.find(n =>
        n.network_acl_id === sub.network_acl_id &&
        (!inst.account_id || n.account_id === inst.account_id) &&
        (!inst.region || n.region === inst.region)
      ) || { network_acl_id: sub.network_acl_id, display_name: sub.network_acl_name || sub.network_acl_id, subnet_name: sub.display_name };
    };
    const naclMap = new Map();
    const attachNaclFromSub = (sid, sname) => {
      const n = findSubnetNacl(sid);
      if (n && !naclMap.has(n.network_acl_id)) {
        naclMap.set(n.network_acl_id, { ...n, matched_subnets: [sname || sid] });
      } else if (n && sname) {
        const cur = naclMap.get(n.network_acl_id);
        if (!cur.matched_subnets.includes(sname)) cur.matched_subnets.push(sname);
      }
    };
    attachNaclFromSub(inst.subnet_id, inst.subnet_name);
    enis.forEach(e => attachNaclFromSub(e.subnet_id, e.subnet_name));
    const instNacls = Array.from(naclMap.values());

    const fmtSgPreview = sgObj => {
      const inR = sgObj.inbound_rules || [];
      const outR = sgObj.outbound_rules || [];
      const firstIn = inR.slice(0, 2).map(r => `${r.protocol} ${r.port_range} (${r.target})`).join(", ");
      return `${inR.length} In / ${outR.length} Out${firstIn ? ` · ${firstIn}` : ""}`;
    };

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
              ${awsKvRow("Security Groups", instSgs.length ? instSgs.map(g => `<span class="color-pill pill-nsg">${escapeHtml(g.group_name || g.group_id)}</span>`).join(" ") : "-")}
              ${awsKvRow("Subnet Network ACL", instNacls.length ? instNacls.map(n => `<span class="color-pill pill-sec">${escapeHtml(n.display_name || n.network_acl_id)}</span>`).join(" ") : "-")}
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
        ? `<tr><td colspan="10">No Elastic Network Interfaces attached.</td></tr>`
        : enis.map(e => {
            const eniNacl = findSubnetNacl(e.subnet_id);
            return `
            <tr>
              <td><code>${escapeHtml(e.eni_id)}</code> ${e.is_primary ? `<span class="color-pill pill-vcn">eth${e.device_index}</span>` : `eth${e.device_index}`}</td>
              <td>${escapeHtml(e.vpc_name)}</td>
              <td>${escapeHtml(e.subnet_name)}</td>
              <td><span class="color-pill pill-neutral">${escapeHtml(e.private_ip)}</span></td>
              <td>${e.public_ip ? `<span class="color-pill pill-gw">${escapeHtml(e.public_ip)}</span>` : "-"}</td>
              <td>${(e.security_groups || []).map(g => `<span class="color-pill pill-nsg">${escapeHtml(g.group_name || g.group_id)}</span>`).join(" ") || "-"}</td>
              <td>${eniNacl ? `<span class="color-pill pill-sec">${escapeHtml(eniNacl.display_name || eniNacl.network_acl_id)}</span>` : "-"}</td>
              <td><code>${escapeHtml(e.mac_address)}</code></td>
              <td>${e.source_dest_check ? "Enabled" : "Disabled"}</td>
              <td>${awsStatePill(e.status)}</td>
            </tr>
          `;
          }).join("");
      panelHtml = `
        <div class="line-stack">
          <div class="line-section inst-card-net">
            <div class="line-section-head">
              <span style="color:var(--vcn-accent);">Attached ENIs — VPC, Subnet, Security Groups &amp; Network ACLs</span>
              <span class="color-pill pill-vcn">${enis.length} ENI(s)</span>
            </div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>ENI ID</th><th>VPC</th><th>Subnet</th><th>Private IP</th><th>Public IP</th><th>Security Groups</th><th>Network ACL</th><th>MAC</th><th>Src/Dst Check</th><th>State</th></tr></thead>
                <tbody>${eniRows}</tbody>
              </table>
            </div>
            <div style="border-top:1px solid var(--border-color);padding:8px 12px;background:var(--nsg-bg);display:flex;align-items:center;justify-content:space-between;">
              <span style="color:var(--nsg-accent);font-size:14.5px;">Attached Security Groups</span>
              <span class="color-pill pill-nsg">${instSgs.length} Group(s)</span>
            </div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Security Group</th><th>Group ID</th><th>Inbound Rules</th><th>Outbound Rules</th><th>Rule Summary</th></tr></thead>
                <tbody>
                  ${instSgs.length ? instSgs.map(g => `
                    <tr>
                      <td><span class="color-pill pill-nsg">${escapeHtml(g.group_name || g.group_id)}</span></td>
                      <td><code>${escapeHtml(g.group_id)}</code></td>
                      <td>${(g.inbound_rules || []).length}</td>
                      <td>${(g.outbound_rules || []).length}</td>
                      <td style="font-size:12.5px;color:var(--text-secondary);">${escapeHtml(fmtSgPreview(g))}</td>
                    </tr>
                  `).join("") : `<tr><td colspan="5">No Security Groups attached.</td></tr>`}
                </tbody>
              </table>
            </div>
            <div style="border-top:1px solid var(--border-color);padding:8px 12px;background:var(--sec-bg);display:flex;align-items:center;justify-content:space-between;">
              <span style="color:var(--sec-accent);font-size:14.5px;">Attached Subnet Network ACLs (NACLs)</span>
              <span class="color-pill pill-sec">${instNacls.length} NACL(s)</span>
            </div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>NACL Name</th><th>NACL ID</th><th>Subnet(s)</th><th>Inbound Rules</th><th>Outbound Rules</th><th>Default</th></tr></thead>
                <tbody>
                  ${instNacls.length ? instNacls.map(n => `
                    <tr>
                      <td><span class="color-pill pill-sec">${escapeHtml(n.display_name || n.network_acl_id)}</span></td>
                      <td><code>${escapeHtml(n.network_acl_id)}</code></td>
                      <td>${escapeHtml((n.matched_subnets || []).join(", ") || "-")}</td>
                      <td>${(n.inbound_rules || []).length}</td>
                      <td>${(n.outbound_rules || []).length}</td>
                      <td>${n.is_default ? "Yes (Default)" : "Custom"}</td>
                    </tr>
                  `).join("") : `<tr><td colspan="6">Sync Amazon VPC to resolve attached Subnet NACLs.</td></tr>`}
                </tbody>
              </table>
            </div>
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
        <div class="line-stack">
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
                <span class="color-pill pill-nsg">${instSgs.length} Group(s)</span>
              </div>
              <div class="table-wrap">
                <table>
                  <thead><tr><th>Security Group Name</th><th>Group ID</th><th>Rules (In / Out)</th></tr></thead>
                  <tbody>
                    ${instSgs.length ? instSgs.map(g => `<tr><td><span class="color-pill pill-nsg">${escapeHtml(g.group_name || g.group_id)}</span></td><td><code>${escapeHtml(g.group_id)}</code></td><td>${(g.inbound_rules || []).length} / ${(g.outbound_rules || []).length}</td></tr>`).join("") : `<tr><td colspan="3">No security groups attached.</td></tr>`}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          <div class="line-section inst-card-vol">
            <div class="line-section-head">
              <span style="color:var(--sec-accent);">Attached Subnet Network ACLs (NACLs)</span>
              <span class="color-pill pill-sec">${instNacls.length} NACL(s)</span>
            </div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>NACL Name</th><th>NACL ID</th><th>Subnet(s)</th><th>Inbound Rules</th><th>Outbound Rules</th><th>Default</th></tr></thead>
                <tbody>
                  ${instNacls.length ? instNacls.map(n => `
                    <tr>
                      <td><span class="color-pill pill-sec">${escapeHtml(n.display_name || n.network_acl_id)}</span></td>
                      <td><code>${escapeHtml(n.network_acl_id)}</code></td>
                      <td>${escapeHtml((n.matched_subnets || []).join(", ") || "-")}</td>
                      <td>${(n.inbound_rules || []).length}</td>
                      <td>${(n.outbound_rules || []).length}</td>
                      <td>${n.is_default ? "Yes" : "Custom"}</td>
                    </tr>
                  `).join("") : `<tr><td colspan="6">Sync Amazon VPC to inspect attached Subnet NACLs.</td></tr>`}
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
      const mh = inst.metrics_history || {};
      const selHrs = (window._awsEc2MonHours && window._awsEc2MonHours[itemKey]) || 6;
      const winOpts = [{ h: 1, lbl: "1h" }, { h: 6, lbl: "6h" }, { h: 24, lbl: "24h" }, { h: 168, lbl: "7d" }, { h: 360, lbl: "15d" }, { h: 720, lbl: "30d" }];
      const winLabel = winOpts.find(r => r.h === selHrs)?.lbl || `${selHrs}h`;
      const allTs = Object.values(mh).flatMap(arr => Array.isArray(arr) ? arr.map(p => Number(p.ts || 0)) : []).filter(t => t > 0);
      const refNowTs = allTs.length ? Math.max(...allTs) : Math.floor(Date.now() / 1000);
      const cutoffTs = refNowTs - selHrs * 3600;
      const awsMonSpecs = [
        { key: "cpu_percent", title: "CPU utilization", unit: "%", color: "#0ea5e9", cur: inst.cpu_percent },
        { key: "network_in_bytes", title: "Network in", unit: " B", color: "#6366f1", cur: inst.network_in_bytes },
        { key: "network_out_bytes", title: "Network out", unit: " B", color: "#0284c7", cur: inst.network_out_bytes },
        { key: "network_packets_in", title: "Network packets in", unit: "", color: "#16a34a", cur: inst.network_packets_in },
        { key: "network_packets_out", title: "Network packets out", unit: "", color: "#d97706", cur: inst.network_packets_out },
        { key: "memory_percent", title: "mem_used_percent", unit: "%", color: "#8b5cf6", cur: inst.memory_percent }
      ];
      const chartsHtml = typeof renderFwSparkChartSvg === "function"
        ? `<div class="fw-chart-grid" style="grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;">
            ${awsMonSpecs.map(sp => {
              const rawPts = Array.isArray(mh[sp.key]) ? mh[sp.key] : [];
              const pts = rawPts.filter(p => !p.ts || p.ts >= cutoffTs);
              const curV = sp.cur !== null && sp.cur !== undefined ? Number(sp.cur) : null;
              return renderFwSparkChartSvg(sp.title, `CloudWatch (${winLabel})`, pts, [], curV, sp.unit, sp.color, { inlineSub: true });
            }).join("")}
          </div>`
        : `<div class="line-kv-list">
            ${awsKvRow("CPU utilization", hasCpu ? `${cpuPct}%` : "-")}
            ${awsKvRow("Network in", awsFmtBytes(inst.network_in_bytes))}
            ${awsKvRow("Network out", awsFmtBytes(inst.network_out_bytes))}
            ${awsKvRow("Network packets in", inst.network_packets_in ?? "-")}
            ${awsKvRow("Network packets out", inst.network_packets_out ?? "-")}
            ${awsKvRow("mem_used_percent", hasMem ? `${memPct}%` : "-")}
          </div>`;
      panelHtml = `
        <div class="vcn-group-list" style="gap:10px;">
          <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding:10px 14px;border-radius:10px;background:var(--bg-subtle);border:1px solid var(--border-color);">
            <span style="color:var(--vcn-accent);font-size:15.5px;">AWS CloudWatch Telemetry (AWS/EC2 &amp; CWAgent)</span>
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              <span class="status-pill status-enabled">Tier: ${escapeHtml(inst.monitoring_state || "Basic")}</span>
              <span class="color-pill pill-vcn">Last Poll: ${inst.metrics_updated_at ? escapeHtml(formatUtc(inst.metrics_updated_at)) : "Pending"}</span>
            </div>
          </div>
          <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">
            <span style="font-size:15.5px;color:var(--text-muted);">Metrics History Window (AWS/EC2 · ${winLabel} Saved)</span>
            <div class="snmp-win-bar">
              ${winOpts.map(r => `<button type="button" class="snmp-win-btn ${selHrs === r.h ? "active" : ""}" onclick="event.stopPropagation();window._awsEc2MonHours=window._awsEc2MonHours||{};window._awsEc2MonHours['${escapeAttr(itemKey)}']=${r.h};renderAwsComputeBodyOnly(false);">${r.lbl}</button>`).join("")}
            </div>
          </div>
          ${chartsHtml}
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
          <div class="inst-center-metrics">
            <div class="fw-mini-meter">
              <div class="fw-mini-meter-top"><span>CPU</span><span>${hasCpu ? `${cpuPct}%` : "-"}</span></div>
              <div class="fw-mini-track"><div class="fw-mini-fill" style="width:${hasCpu ? Math.max(4, cpuPct) : 0}%;background:${cpuColor};"></div></div>
            </div>
            <div class="fw-mini-meter" title="${hasMem ? `CloudWatch Agent mem_used_percent: ${memPct}%` : "CloudWatch Agent (mem_used_percent) not installed on this EC2 instance"}">
              <div class="fw-mini-meter-top"><span>Memory</span><span>${hasMem ? `${memPct}%` : "N/A"}</span></div>
              <div class="fw-mini-track"><div class="fw-mini-fill" style="width:${hasMem ? Math.max(4, memPct) : 0}%;background:${memColor};"></div></div>
            </div>
          </div>
          <div class="vcn-group-right">
            <span class="color-pill pill-neutral">${escapeHtml(inst.private_ip)}${inst.public_ip ? ` / ${escapeHtml(inst.public_ip)}` : ""}</span>
            <span class="color-pill pill-vcn">${escapeHtml(inst.vpc_name)}</span>
            <span class="color-pill pill-subnet">${escapeHtml(inst.availability_zone)}</span>
            ${awsStatePill(inst.state)}
          </div>
        </button>
        <div class="vcn-group-body">
          <div class="inner-tabs">
            ${tabBtn("details", "Details", null)}
            ${tabBtn("networking", "Networking", enis.length)}
            ${tabBtn("storage", "Storage", vols.length)}
            ${tabBtn("security", "Security", `${instSgs.length} SG · ${instNacls.length} NACL`)}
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

function renderAwsLaunchConfigurationsView() {
  const items = filterAwsComputeList(awsComputeData.launch_configurations || awsComputeData.launch_templates, lt => `${lt.image_id} ${lt.instance_type} ${lt.config_kind || ""} ${lt.created_by}`);
  if (!items.length) return `<div class="empty-state">No EC2 Launch Templates or Auto Scaling Launch Configurations found in the selected scope.</div>`;
  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Launch Configuration Name</th><th>Kind</th><th>ID / Name</th><th>Versions</th><th>Instance Type</th><th>AMI ID</th><th>Key Pair</th><th>EBS Opt</th><th>Created By / IAM Role</th><th>Region</th></tr></thead>
        <tbody>
          ${items.map(lt => `
            <tr>
              <td>${escapeHtml(lt.display_name)}</td>
              <td><span class="color-pill ${String(lt.config_kind || "").includes("Auto Scaling") ? "pill-vcn" : "pill-subnet"}">${escapeHtml(lt.config_kind || "Launch Configuration")}</span></td>
              <td><code>${escapeHtml(lt.config_id || lt.launch_template_id)}</code></td>
              <td>${lt.default_version !== null && lt.default_version !== undefined ? `v${lt.default_version} / v${lt.latest_version ?? "-"}` : "-"}</td>
              <td><span class="color-pill pill-rt">${escapeHtml(lt.instance_type)}</span></td>
              <td><code>${escapeHtml(lt.image_id)}</code></td>
              <td>${escapeHtml(lt.key_name)}</td>
              <td>${lt.ebs_optimized ? "Yes" : "No"}</td>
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

function renderAwsReservedInstancesView() {
  const items = filterAwsComputeList(awsComputeData.reserved_instances, ri =>
    `${ri.reserved_instances_id} ${ri.instance_type} ${ri.availability_zone} ${ri.product_description} ${ri.offering_class} ${ri.offering_type} ${ri.state}`
  );
  if (!items.length) return `<div class="empty-state">No EC2 Reserved Instances found in the selected scope.</div>`;
  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Reserved Instance</th><th>Reservation ID</th><th>Instance Type</th><th>Count</th><th>Scope / AZ</th><th>Platform</th><th>Offering</th><th>Term / Price</th><th>Period</th><th>State</th></tr></thead>
        <tbody>
          ${items.map(ri => `
            <tr>
              <td>${escapeHtml(ri.display_name)}</td>
              <td><code>${escapeHtml(ri.reserved_instances_id)}</code></td>
              <td><span class="color-pill pill-rt">${escapeHtml(ri.instance_type)}</span></td>
              <td><strong>${escapeHtml(String(ri.instance_count ?? 0))}</strong></td>
              <td>${escapeHtml(ri.scope)}${ri.availability_zone && ri.availability_zone !== "-" ? ` · ${escapeHtml(ri.availability_zone)}` : ""}</td>
              <td>${escapeHtml(ri.product_description)}</td>
              <td>${escapeHtml(ri.offering_class)} (${escapeHtml(ri.offering_type)})</td>
              <td>${escapeHtml(ri.duration)}${ri.fixed_price !== null && ri.fixed_price !== undefined ? ` · ${escapeHtml(String(ri.fixed_price))} ${escapeHtml(ri.currency_code || "USD")}` : ""}</td>
              <td style="font-size:12px;">${escapeHtml(formatUtc(ri.start_time))} → ${escapeHtml(formatUtc(ri.end_time))}</td>
              <td>${awsStatePill(ri.state)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function renderAwsElasticIpsView() {
  const items = filterAwsComputeList(awsComputeData.elastic_ips, eip =>
    `${eip.public_ip} ${eip.private_ip} ${eip.allocation_id} ${eip.association_id} ${eip.instance_id} ${eip.instance_name} ${eip.network_interface_id}`
  );
  if (!items.length) return `<div class="empty-state">No Elastic IPs (EIPs) found in the selected scope.</div>`;
  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Name / Elastic IP</th><th>Public IPv4</th><th>Allocation ID</th><th>Association ID</th><th>Attached Instance</th><th>Network Interface</th><th>Private IP</th><th>Domain / Pool</th><th>Region</th></tr></thead>
        <tbody>
          ${items.map(eip => `
            <tr>
              <td>${escapeHtml(eip.display_name)}</td>
              <td><span class="color-pill pill-vcn"><code>${escapeHtml(eip.public_ip)}</code></span></td>
              <td><code>${escapeHtml(eip.allocation_id)}</code></td>
              <td><code>${escapeHtml(eip.association_id)}</code></td>
              <td>${eip.instance_id ? `${escapeHtml(eip.instance_name)} <span class="field-hint">(<code>${escapeHtml(eip.instance_id)}</code>)</span>` : `<span class="field-hint">Unassociated</span>`}</td>
              <td><code>${escapeHtml(eip.network_interface_id)}</code></td>
              <td><code>${escapeHtml(eip.private_ip)}</code></td>
              <td>${escapeHtml(eip.domain)} · ${escapeHtml(eip.public_ipv4_pool)}</td>
              <td>${escapeHtml(eip.region)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function renderAwsNetworkInterfacesView() {
  const items = filterAwsComputeList(awsComputeData.network_interfaces, eni =>
    `${eni.eni_id} ${eni.description} ${eni.private_ip} ${eni.public_ip} ${eni.mac_address} ${eni.vpc_name} ${eni.subnet_name} ${eni.instance_id} ${eni.instance_name}`
  );
  if (!items.length) return `<div class="empty-state">No Elastic Network Interfaces (ENIs) found in the selected scope.</div>`;
  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Network Interface</th><th>ENI ID</th><th>Type</th><th>Private IPv4</th><th>Public IPv4</th><th>VPC / Subnet</th><th>Attached Instance</th><th>Security Groups</th><th>MAC / SrcDstChk</th><th>Status</th></tr></thead>
        <tbody>
          ${items.map(eni => {
            const sgBadges = (eni.security_groups || []).map(g => `<span class="color-pill pill-nsg">${escapeHtml(g.group_name || g.group_id)}</span>`).join(" ") || "-";
            return `
              <tr>
                <td>${escapeHtml(eni.display_name)}<div class="field-hint">${escapeHtml(eni.description)}</div></td>
                <td><code>${escapeHtml(eni.eni_id)}</code></td>
                <td><span class="color-pill pill-rt">${escapeHtml(eni.interface_type)}</span></td>
                <td><code>${escapeHtml(eni.private_ip)}</code></td>
                <td>${eni.public_ip ? `<code>${escapeHtml(eni.public_ip)}</code>` : "-"}</td>
                <td>${escapeHtml(eni.vpc_name)}<div class="field-hint">${escapeHtml(eni.subnet_name)} (${escapeHtml(eni.availability_zone)})</div></td>
                <td>${eni.instance_id ? `${escapeHtml(eni.instance_name)} <div class="field-hint"><code>${escapeHtml(eni.instance_id)}</code> · eth${eni.device_index ?? 0}</div>` : `<span class="field-hint">${escapeHtml(eni.attachment_status || "detached")}</span>`}</td>
                <td>${sgBadges}</td>
                <td style="font-size:12px;"><code>${escapeHtml(eni.mac_address)}</code><div class="field-hint">Src/Dst Check: ${eni.source_dest_check ? "Enabled" : "Disabled"}</div></td>
                <td>${awsStatePill(eni.status)}</td>
              </tr>
            `;
          }).join("")}
        </tbody>
      </table>
    </div>
  `;
}

// =========================================================================
// Shared AWS Scoped Dropdown & Filter Helpers (Storage & Load Balancing)
// =========================================================================
function buildAwsScopedDropdown(id, fnName, kind, selectedValue, options, dotColor) {
  const active = options.find(o => o.value === selectedValue) || options[0] || { label: "All", color: dotColor };
  const optsHtml = options.map(opt => `
    <button type="button" class="graphic-option ${opt.value === selectedValue ? "selected" : ""}" onclick="${fnName}('${kind}', '${escapeAttr(opt.value)}')">
      <span class="dot-indicator" style="background-color:${opt.color || dotColor};"></span>
      <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(opt.label)}</span>
      ${opt.value === selectedValue ? `<span style="margin-left:auto;color:var(--accent);">&#10003;</span>` : ""}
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

function buildAwsAcctAndRegionOptions(items) {
  const acctOpts = [
    { value: "ALL", label: "All AWS Accounts", color: "#64748b" },
    ...awsAccounts.map(a => ({ value: a.id, label: `${a.account_label || a.account_name || a.account_id} (${a.account_id || ""})`, color: "#ff9900" }))
  ];
  const regions = Array.from(new Set(items.map(x => x.region).filter(Boolean))).sort();
  const regOpts = [
    { value: "ALL", label: "All Regions", color: "#64748b" },
    ...regions.map(r => ({ value: r, label: r, color: "#0ea5e9" }))
  ];
  return { acctOpts, regOpts };
}

function filterAwsScopedItems(items, acctFilter, regFilter, query, extraFn) {
  const q = (query || "").trim().toLowerCase();
  return (items || []).filter(item => {
    if (!_awsMatchesAccount(item, acctFilter)) return false;
    if (regFilter !== "ALL" && item.region !== regFilter) return false;
    if (!q) return true;
    const base = `${item.display_name || ""} ${item.id || ""} ${item.region || ""} ${item.account_label || ""} ${item.account_id || ""} ${extraFn ? extraFn(item) : ""}`.toLowerCase();
    return base.includes(q);
  });
}

function renderAwsDomainShell(container, stageClass, { title, dotColor, syncInfo, syncing, controlsBarId, tabsBarId, bodyId }) {
  const errMsg = awsApiError
    ? `<div class="alert-error"><span>${escapeHtml(awsApiError)}</span></div>`
    : (syncInfo.last_error ? `<div class="alert-error"><span>Sync warning: ${escapeHtml(syncInfo.last_error)}</span></div>` : "");
  container.innerHTML = `
    <div class="${stageClass}" style="display:flex;flex-direction:column;flex:1;min-height:0;">
      ${errMsg}
      <div class="sync-bar">
        <div class="sync-meta">
          <span class="sync-chip"><span class="dot-indicator" style="background-color:#10b981;"></span>Last Sync: ${escapeHtml(formatUtc(syncInfo.last_sync_at))}</span>
        </div>
        <div class="sync-controls" id="${controlsBarId}"></div>
      </div>
      <div class="net-tabs" id="${tabsBarId}"></div>
      <div id="${bodyId}" style="flex:1;display:flex;flex-direction:column;"></div>
    </div>
  `;
}

// =========================================================================
// AWS EBS Storage & Data Lifecycle Manager (DLM) Module
// =========================================================================
function setAwsStorageTab(tabId) {
  activeAwsStorageTab = tabId;
  sessionStorage.setItem("nmon_aws_storage_tab", tabId);
  renderAwsStorageControlsAndBody(true);
}

function selectAwsStorageFilter(kind, value) {
  closeAllDropdowns();
  if (kind === "account") awsStorageAccountFilter = value;
  else if (kind === "region") awsStorageRegionFilter = value;
  renderAwsStorageControlsAndBody(false);
}

function renderAwsStorageModule(container, stageClass) {
  renderAwsDomainShell(container, stageClass, {
    title: "AWS EBS Storage & Lifecycle Manager",
    dotColor: "#0284c7",
    syncInfo: awsStorageData.sync_info || {},
    syncing: awsStorageIsSyncing,
    controlsBarId: "awsStorageSyncControlsBar",
    tabsBarId: "awsStorageTabsBar",
    bodyId: "awsStorageTabBody"
  });
  renderAwsStorageControlsAndBody(false);
}

function renderAwsStorageControlsAndBody(animateBody) {
  const summary = awsStorageData.summary || {};
  const allItems = [
    ...(awsStorageData.volumes || []),
    ...(awsStorageData.snapshots || []),
    ...(awsStorageData.lifecycle_policies || [])
  ];
  const { acctOpts, regOpts } = buildAwsAcctAndRegionOptions(allItems);

  const controlsEl = document.getElementById("awsStorageSyncControlsBar");
  if (controlsEl) {
    controlsEl.innerHTML = `
      ${buildAwsScopedDropdown("awsStAcct", "selectAwsStorageFilter", "account", awsStorageAccountFilter, acctOpts, "#ff9900")}
      ${buildAwsScopedDropdown("awsStReg", "selectAwsStorageFilter", "region", awsStorageRegionFilter, regOpts, "#0ea5e9")}
      <input type="text" class="filter-input" placeholder="Search volume, snapshot, DLM..." value="${escapeHtml(awsStorageSearchFilter)}" oninput="awsStorageSearchFilter=this.value; renderAwsStorageBodyOnly(false);" />
      <button type="button" class="btn-primary" onclick="syncAwsStorageNow()" ${awsStorageIsSyncing ? "disabled" : ""}>${awsStorageIsSyncing ? "Syncing..." : "Sync Storage"}</button>
    `;
  }

  const tabsEl = document.getElementById("awsStorageTabsBar");
  if (tabsEl) {
    const cntMap = {
      volumes: summary.volumes ?? (awsStorageData.volumes || []).length,
      snapshots: summary.snapshots ?? (awsStorageData.snapshots || []).length,
      lifecycle_policies: summary.lifecycle_policies ?? (awsStorageData.lifecycle_policies || []).length
    };
    tabsEl.innerHTML = AWS_STORAGE_TABS.map(tab => `
      <button type="button" class="net-tab ${activeAwsStorageTab === tab.id ? "active" : ""}" onclick="setAwsStorageTab('${tab.id}')">
        <span>${escapeHtml(tab.label)}</span>
        <span class="tab-count">${cntMap[tab.id] ?? 0}</span>
      </button>
    `).join("");
  }

  renderAwsStorageBodyOnly(animateBody);
}

function renderAwsStorageBodyOnly(animate) {
  const target = document.getElementById("awsStorageTabBody");
  if (!target) return;
  const animClass = animate ? "subtab-stage" : "";
  let html = "";
  if (activeAwsStorageTab === "volumes") html = renderAwsVolumesView();
  else if (activeAwsStorageTab === "snapshots") html = renderAwsSnapshotsView();
  else if (activeAwsStorageTab === "lifecycle_policies") html = renderAwsDlmPoliciesView();
  target.innerHTML = `<div class="${animClass}">${html}</div>`;
}

function renderAwsVolumesView() {
  const items = filterAwsScopedItems(awsStorageData.volumes, awsStorageAccountFilter, awsStorageRegionFilter, awsStorageSearchFilter, v =>
    `${v.volume_id} ${v.volume_type} ${v.availability_zone} ${v.snapshot_id} ${(v.attachments || []).map(a => `${a.instance_id} ${a.instance_name} ${a.device}`).join(" ")}`
  );
  if (!items.length) return `<div class="empty-state">No EBS Volumes found in the selected scope.</div>`;
  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Volume Name</th><th>Volume ID</th><th>Type / Size</th><th>IOPS / Throughput</th><th>Attached Instance / Device</th><th>Encryption / Snapshot</th><th>Availability Zone</th><th>Created</th><th>State</th></tr></thead>
        <tbody>
          ${items.map(v => {
            const attHtml = (v.attachments || []).length
              ? (v.attachments || []).map(a => `${escapeHtml(a.instance_name)} <span class="field-hint">(<code>${escapeHtml(a.instance_id)}</code> · <code>${escapeHtml(a.device)}</code>${a.delete_on_termination ? " · DoT" : ""})</span>`).join("<br/>")
              : `<span class="field-hint">Not attached</span>`;
            const perf = [v.iops ? `${v.iops} IOPS` : "", v.throughput ? `${v.throughput} MB/s` : ""].filter(Boolean).join(" · ") || "-";
            return `
              <tr>
                <td>${escapeHtml(v.display_name)}${v.multi_attach_enabled ? ` <span class="color-pill pill-vcn">Multi-Attach</span>` : ""}</td>
                <td><code>${escapeHtml(v.volume_id)}</code></td>
                <td><span class="color-pill pill-subnet">${escapeHtml(v.volume_type)}</span> <strong>${escapeHtml(String(v.size_gb ?? 0))} GiB</strong></td>
                <td>${escapeHtml(perf)}</td>
                <td>${attHtml}</td>
                <td>${v.encrypted ? `<span class="color-pill pill-gw">Encrypted</span>` : `<span class="color-pill pill-neutral">Unencrypted</span>`}${v.snapshot_id && v.snapshot_id !== "-" ? `<div class="field-hint">From <code>${escapeHtml(v.snapshot_id)}</code></div>` : ""}</td>
                <td>${escapeHtml(v.availability_zone)} <div class="field-hint">${escapeHtml(v.region)}</div></td>
                <td style="font-size:12px;">${escapeHtml(formatUtc(v.create_time))}</td>
                <td>${awsStatePill(v.state)}</td>
              </tr>
            `;
          }).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function renderAwsSnapshotsView() {
  const items = filterAwsScopedItems(awsStorageData.snapshots, awsStorageAccountFilter, awsStorageRegionFilter, awsStorageSearchFilter, s =>
    `${s.snapshot_id} ${s.volume_id} ${s.description} ${s.storage_tier}`
  );
  if (!items.length) return `<div class="empty-state">No EBS Snapshots owned by this account in the selected scope.</div>`;
  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Snapshot Name</th><th>Snapshot ID</th><th>Source Volume</th><th>Volume Size / Full Size</th><th>Progress / Tier</th><th>Encrypted</th><th>Description</th><th>Started</th><th>Region</th><th>State</th></tr></thead>
        <tbody>
          ${items.map(s => {
            const fullGiB = s.full_snapshot_size_bytes ? ` (${(s.full_snapshot_size_bytes / (1024 ** 3)).toFixed(2)} GiB full)` : "";
            return `
              <tr>
                <td>${escapeHtml(s.display_name)}</td>
                <td><code>${escapeHtml(s.snapshot_id)}</code></td>
                <td><code>${escapeHtml(s.volume_id)}</code></td>
                <td><strong>${escapeHtml(String(s.volume_size_gb ?? 0))} GiB</strong><div class="field-hint">${escapeHtml(fullGiB)}</div></td>
                <td>${escapeHtml(s.progress)} · <span class="color-pill pill-neutral">${escapeHtml(s.storage_tier)}</span></td>
                <td>${s.encrypted ? `<span class="color-pill pill-gw">Yes</span>` : "No"}</td>
                <td style="font-size:12px;max-width:260px;">${escapeHtml(s.description)}</td>
                <td style="font-size:12px;">${escapeHtml(formatUtc(s.start_time))}</td>
                <td>${escapeHtml(s.region)}</td>
                <td>${awsStatePill(s.state)}</td>
              </tr>
            `;
          }).join("")}
        </tbody>
      </table>
    </div>
  `;
}

function renderAwsDlmPoliciesView() {
  const items = filterAwsScopedItems(awsStorageData.lifecycle_policies, awsStorageAccountFilter, awsStorageRegionFilter, awsStorageSearchFilter, p =>
    `${p.policy_id} ${p.policy_type} ${(p.resource_types || []).join(" ")} ${(p.target_tags || []).join(" ")} ${(p.schedules_summary || []).join(" ")}`
  );
  if (!items.length) return `<div class="empty-state">No Data Lifecycle Manager (DLM) Policies found in the selected scope.</div>`;
  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Description / Policy</th><th>Policy ID</th><th>Type / Targets</th><th>Target Tags</th><th>Schedules & Retention</th><th>IAM Role</th><th>Region</th><th>State</th></tr></thead>
        <tbody>
          ${items.map(p => `
            <tr>
              <td>${escapeHtml(p.display_name)}${p.default_policy ? ` <span class="color-pill pill-vcn">Default</span>` : ""}</td>
              <td><code>${escapeHtml(p.policy_id)}</code></td>
              <td><span class="color-pill pill-rt">${escapeHtml(p.policy_type)}</span><div class="field-hint">${escapeHtml((p.resource_types || []).join(", ") || "-")}</div></td>
              <td>${(p.target_tags || []).length ? (p.target_tags || []).map(t => `<span class="color-pill pill-subnet">${escapeHtml(t)}</span>`).join(" ") : "-"}</td>
              <td style="font-size:12px;">${(p.schedules_summary || []).length ? (p.schedules_summary || []).map(sc => `<div>${escapeHtml(sc)}</div>`).join("") : "-"}</td>
              <td style="font-size:12px;"><code>${escapeHtml(p.execution_role_arn)}</code></td>
              <td>${escapeHtml(p.region)}</td>
              <td>${awsStatePill(p.state)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

// =========================================================================
// AWS Elastic Load Balancing (ELBv2: Load Balancers, Target Groups, Trust Stores)
// =========================================================================
function setAwsLbTab(tabId) {
  activeAwsLbTab = tabId;
  sessionStorage.setItem("nmon_aws_lb_tab", tabId);
  renderAwsLbControlsAndBody(true);
}

function toggleAwsLbItem(key) {
  if (expandedAwsLbItems.has(key)) expandedAwsLbItems.delete(key);
  else expandedAwsLbItems.add(key);
  renderAwsLbBodyOnly(false);
}

function selectAwsLbFilter(kind, value) {
  closeAllDropdowns();
  if (kind === "account") {
    awsLbAccountFilter = value;
    awsLbVpcFilter = "ALL";
    awsLbSubnetFilter = "ALL";
  } else if (kind === "region") {
    awsLbRegionFilter = value;
    awsLbVpcFilter = "ALL";
    awsLbSubnetFilter = "ALL";
  } else if (kind === "vpc") {
    awsLbVpcFilter = value;
    awsLbSubnetFilter = "ALL";
  } else if (kind === "subnet") {
    awsLbSubnetFilter = value;
  }
  renderAwsLbControlsAndBody(false);
}

function renderAwsLbModule(container, stageClass) {
  renderAwsDomainShell(container, stageClass, {
    title: "AWS Elastic Load Balancing (ALB / NLB / GWLB)",
    dotColor: "#7c3aed",
    syncInfo: awsLbData.sync_info || {},
    syncing: awsLbIsSyncing,
    controlsBarId: "awsLbSyncControlsBar",
    tabsBarId: "awsLbTabsBar",
    bodyId: "awsLbTabBody"
  });
  renderAwsLbControlsAndBody(false);
}

function renderAwsLbControlsAndBody(animateBody) {
  const summary = awsLbData.summary || {};
  const allItems = [
    ...(awsLbData.load_balancers || []),
    ...(awsLbData.target_groups || []),
    ...(awsLbData.trust_stores || [])
  ];
  const { acctOpts, regOpts } = buildAwsAcctAndRegionOptions(allItems);

  const lbVpcs = Array.from(new Set(allItems.map(x => x.vpc_id).filter(Boolean))).sort();
  const lbVpcOpts = [
    { value: "ALL", label: "All VPCs", color: "#ff9900" },
    ...lbVpcs.map(vid => {
      const sample = allItems.find(x => x.vpc_id === vid);
      return { value: vid, label: (sample && sample.vpc_name && sample.vpc_name !== vid) ? `${sample.vpc_name} (${vid})` : vid, color: "#ff9900" };
    })
  ];
  const lbSubnets = Array.from(new Set(
    (awsVpcData.subnets || [])
      .filter(s => (awsLbAccountFilter === "ALL" || _awsMatchesAccount(s, awsLbAccountFilter)) &&
                   (awsLbRegionFilter === "ALL" || s.region === awsLbRegionFilter) &&
                   (awsLbVpcFilter === "ALL" || s.vpc_id === awsLbVpcFilter))
      .map(s => s.subnet_id)
      .filter(Boolean)
  )).sort();
  const lbSubnetOpts = [
    { value: "ALL", label: "All Subnets", color: "#0f766e" },
    ...lbSubnets.map(sid => {
      const sObj = (awsVpcData.subnets || []).find(s => s.subnet_id === sid);
      return { value: sid, label: sObj ? `${sObj.display_name} (${sid})` : sid, color: "#0f766e" };
    })
  ];

  const controlsEl = document.getElementById("awsLbSyncControlsBar");
  if (controlsEl) {
    controlsEl.innerHTML = `
      ${buildAwsScopedDropdown("awsLbAcct", "selectAwsLbFilter", "account", awsLbAccountFilter, acctOpts, "#ff9900")}
      ${buildAwsScopedDropdown("awsLbReg", "selectAwsLbFilter", "region", awsLbRegionFilter, regOpts, "#0ea5e9")}
      ${buildAwsScopedDropdown("awsLbVpc", "selectAwsLbFilter", "vpc", awsLbVpcFilter, lbVpcOpts, "#ff9900")}
      ${buildAwsScopedDropdown("awsLbSub", "selectAwsLbFilter", "subnet", awsLbSubnetFilter, lbSubnetOpts, "#0f766e")}
      <input type="text" class="filter-input" placeholder="Search LB, DNS, target group, trust store..." value="${escapeHtml(awsLbSearchFilter)}" oninput="awsLbSearchFilter=this.value; renderAwsLbBodyOnly(false);" />
      <button type="button" class="btn-primary" onclick="syncAwsLbNow()" ${awsLbIsSyncing ? "disabled" : ""}>${awsLbIsSyncing ? "Syncing..." : "Sync Load Balancing"}</button>
    `;
  }

  const tabsEl = document.getElementById("awsLbTabsBar");
  if (tabsEl) {
    const cntMap = {
      load_balancers: summary.load_balancers ?? (awsLbData.load_balancers || []).length,
      target_groups: summary.target_groups ?? (awsLbData.target_groups || []).length,
      trust_stores: summary.trust_stores ?? (awsLbData.trust_stores || []).length
    };
    tabsEl.innerHTML = AWS_LB_TABS.map(tab => `
      <button type="button" class="net-tab ${activeAwsLbTab === tab.id ? "active" : ""}" onclick="setAwsLbTab('${tab.id}')">
        ${typeof tabIconSvg==="function"?tabIconSvg(tab.id):""}<span>${escapeHtml(tab.label)}</span>
        <span class="tab-count">${cntMap[tab.id] ?? 0}</span>
      </button>
    `).join("");
  }

  renderAwsLbBodyOnly(animateBody);
}

function renderAwsLbBodyOnly(animate) {
  const target = document.getElementById("awsLbTabBody");
  if (!target) return;
  const animClass = animate ? "subtab-stage" : "";
  let html = "";
  if (activeAwsLbTab === "load_balancers") html = renderAwsLoadBalancersView();
  else if (activeAwsLbTab === "target_groups") html = renderAwsTargetGroupsView();
  else if (activeAwsLbTab === "trust_stores") html = renderAwsTrustStoresView();
  target.innerHTML = `<div class="${animClass}">${html}</div>`;
}

function renderAwsLoadBalancersView() {
  const items = filterAwsScopedItems(awsLbData.load_balancers, awsLbAccountFilter, awsLbRegionFilter, awsLbSearchFilter, lb =>
    `${lb.dns_name} ${lb.lb_type} ${lb.scheme} ${lb.vpc_name} ${(lb.private_ips || []).join(" ")} ${(lb.public_ips || []).join(" ")} ${(lb.security_groups || []).map(g => `${g.group_name} ${g.group_id}`).join(" ")} ${(lb.network_acls || []).map(n => `${n.display_name} ${n.network_acl_id}`).join(" ")} ${lb.load_balancer_arn}`
  ).filter(lb => {
    if (awsLbVpcFilter !== "ALL" && lb.vpc_id !== awsLbVpcFilter) return false;
    if (awsLbSubnetFilter !== "ALL") {
      const azSubs = (lb.availability_zones || []).map(a => a.subnet_id).filter(Boolean);
      const subIds = lb.subnet_ids || azSubs;
      if (!subIds.includes(awsLbSubnetFilter)) return false;
    }
    return true;
  });
  if (!items.length) return `<div class="empty-state">No Elastic Load Balancers found in the selected scope.</div>`;

  const cards = items.map(lb => {
    const k = `lb:${lb.id}`;
    const isOpen = Boolean(awsLbSearchFilter.trim()) || expandedAwsLbItems.has(k);
    const sgList = lb.security_groups || [];
    const naclList = lb.network_acls || [];
    const privIps = lb.private_ips || [];
    const pubIps = lb.public_ips || [];

    const sgBadges = sgList.map(g => `<span class="color-pill pill-nsg">${escapeHtml(g.group_name || g.group_id)} <code>(${escapeHtml(g.group_id)})</code></span>`).join(" ") || "-";
    const naclBadges = naclList.map(n => `<span class="color-pill pill-sec">${escapeHtml(n.display_name || n.network_acl_id)} <code>(${escapeHtml(n.network_acl_id)})</code>${n.is_default ? " · Default" : ""}</span>`).join(" ") || "-";

    const subnetsList = (lb.subnets && lb.subnets.length)
      ? lb.subnets
      : (lb.availability_zones || []).map(az => ({
          subnet_id: az.subnet_id,
          subnet_name: az.subnet_name || az.subnet_id,
          cidr_block: az.subnet_cidr || "-",
          availability_zone: az.zone_name || "-"
        }));
    const subnetRowsHtml = subnetsList.length ? subnetsList.map(sn => `
      <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:4px;font-size:12.5px;line-height:1.35;">
        <span class="color-pill pill-subnet">${escapeHtml(sn.subnet_name || sn.subnet_id)}</span>
        <code>${escapeHtml(sn.cidr_block || "-")}</code>
        <span class="field-hint">(<code>${escapeHtml(sn.subnet_id)}</code> · ${escapeHtml(sn.availability_zone || "-")})</span>
      </div>
    `).join("") : "-";

    const lstTable = (lb.listeners || []).length ? `
      <div class="table-wrap" style="margin-top:8px;">
        <table>
          <thead><tr><th>Listener Name</th><th>Protocol : Port</th><th>SSL Policy / Certs</th><th>mTLS</th><th>Default Action(s)</th></tr></thead>
          <tbody>
            ${(lb.listeners || []).map(l => {
              const lname = l.listener_name || `${lb.display_name} (${l.protocol}:${l.port ?? "-"})`;
              return `
              <tr>
                <td><strong>${escapeHtml(lname)}</strong></td>
                <td><span class="color-pill pill-vcn">${escapeHtml(l.protocol)}:${escapeHtml(String(l.port ?? "-"))}</span></td>
                <td>${escapeHtml(l.ssl_policy)} (${l.certificates_count || 0} cert)</td>
                <td>${l.mtls_mode && l.mtls_mode !== "off" ? `<span class="color-pill pill-sec">${escapeHtml(l.mtls_mode)}</span>` : "off"}</td>
                <td style="font-size:12px;">${escapeHtml((l.default_actions || []).join(", ") || "-")}</td>
              </tr>
            `;
            }).join("")}
          </tbody>
        </table>
      </div>
    ` : `<div class="field-hint">No listeners configured on this Load Balancer.</div>`;

    const ipHeaderPills = [
      ...pubIps.slice(0, 2).map(ip => `<span class="color-pill pill-gw">Public: <code>${escapeHtml(ip)}</code></span>`),
      ...privIps.slice(0, 2).map(ip => `<span class="color-pill pill-subnet">Private: <code>${escapeHtml(ip)}</code></span>`)
    ].join(" ");

    return `
      <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-aws-lb-item="${escapeAttr(k)}">
        <button type="button" class="vcn-group-header" onclick="toggleAwsLbItem('${escapeAttr(k)}')">
          <div class="vcn-group-left">
            ${chevronSvg()}
            <span class="icon-badge icon-vcn">${vcnIconSvg()}</span>
            <span class="vcn-group-title">${escapeHtml(lb.display_name)}</span>
            <span class="color-pill pill-vcn">${escapeHtml(lb.lb_type)} · ${escapeHtml(lb.scheme)}</span>
            <span class="color-pill pill-rt"><code>${escapeHtml(lb.dns_name)}</code></span>
            ${ipHeaderPills}
          </div>
          <div class="vcn-group-right">
            <span class="color-pill pill-subnet">${(lb.listeners || []).length} Listener(s)</span>
            <span class="color-pill pill-nsg">${sgList.length} SG · ${naclList.length} NACL</span>
            <span class="color-pill pill-neutral">${escapeHtml(lb.region)}</span>
            ${awsStatePill(lb.state)}
          </div>
        </button>
        <div class="vcn-group-body">
          <div class="aws-lb-kv-grid">
            <div>
              ${awsKvRow("DNS Name", `<code>${escapeHtml(lb.dns_name)}</code>`)}
              ${awsKvRow("Public IPv4 Address(es)", pubIps.length ? pubIps.map(ip => `<code>${escapeHtml(ip)}</code>`).join(", ") : "-")}
              ${awsKvRow("Private IPv4 Address(es)", privIps.length ? privIps.map(ip => `<code>${escapeHtml(ip)}</code>`).join(", ") : "-")}
              ${awsKvRow("Account / Region", `${escapeHtml(lb.account_label || lb.account_id)} (${escapeHtml(lb.region)})`)}
              ${awsKvRow("VPC (VCN) / IP Type", `${escapeHtml(lb.vpc_name)} <code>(${escapeHtml(lb.vpc_id)})</code> · ${escapeHtml(lb.ip_address_type)}`)}
              ${awsKvRow("Subnets & CIDRs", subnetRowsHtml)}
              ${awsKvRow("Hosted Zone / Created", `<code>${escapeHtml(lb.canonical_hosted_zone_id)}</code> · ${escapeHtml(formatUtc(lb.created_time))}`)}
            </div>
            <div>
              ${awsKvRow("Attached Security Groups", sgBadges)}
              ${awsKvRow("Attached Network ACLs (NACLs)", naclBadges)}
              ${awsKvRow("Idle Timeout / Cross-Zone", `${escapeHtml(lb.idle_timeout_sec)}s · Cross-Zone: ${lb.cross_zone_enabled ? "Enabled" : "Disabled"}`)}
              ${awsKvRow("Deletion Protection / S3 Logs", `Prot: ${lb.deletion_protection ? "Yes" : "No"} · Logs: ${lb.access_logs_enabled ? escapeHtml(lb.access_logs_bucket) : "Off"}`)}
            </div>
          </div>
          ${lstTable}
        </div>
      </div>
    `;
  }).join("");
  return `<div class="vcn-group-list">${cards}</div>`;
}

function renderAwsTargetGroupsView() {
  const items = filterAwsScopedItems(awsLbData.target_groups, awsLbAccountFilter, awsLbRegionFilter, awsLbSearchFilter, tg =>
    `${tg.target_group_arn} ${tg.protocol} ${tg.target_type} ${tg.vpc_name} ${(tg.load_balancer_names || []).join(" ")} ${(tg.targets || []).map(t => `${t.target_name || ""} ${t.target_id} ${t.private_ip || ""} ${t.public_ip || ""} ${t.state}`).join(" ")}`
  );
  if (!items.length) return `<div class="empty-state">No ELBv2 Target Groups found in the selected scope.</div>`;

  const cards = items.map(tg => {
    const k = `tg:${tg.id}`;
    const isOpen = Boolean(awsLbSearchFilter.trim()) || expandedAwsLbItems.has(k);
    const hc = tg.health_check || {};
    const targetsHtml = (tg.targets || []).length ? `
      <div class="table-wrap" style="margin-top:8px;">
        <table>
          <thead><tr><th>Backend Name</th><th>Target ID</th><th>Private IP</th><th>Public IP</th><th>Port</th><th>Availability Zone</th><th>Health Port</th><th>Health State</th><th>Details</th></tr></thead>
          <tbody>
            ${(tg.targets || []).map(t => `
              <tr>
                <td><strong>${escapeHtml(t.target_name || t.target_id)}</strong>${t.instance_type ? ` <span class="field-hint">(${escapeHtml(t.instance_type)})</span>` : ""}</td>
                <td><code>${escapeHtml(t.target_id)}</code></td>
                <td>${t.private_ip && t.private_ip !== "-" ? `<span class="color-pill pill-subnet"><code>${escapeHtml(t.private_ip)}</code></span>` : "-"}</td>
                <td>${t.public_ip ? `<code>${escapeHtml(t.public_ip)}</code>` : "-"}</td>
                <td>${escapeHtml(String(t.port ?? "-"))}</td>
                <td>${escapeHtml(t.availability_zone)}</td>
                <td>${escapeHtml(t.health_check_port)}</td>
                <td>${awsStatePill(t.state)}</td>
                <td style="font-size:12px;">${escapeHtml(t.reason ? `${t.reason}${t.description ? ` — ${t.description}` : ""}` : (t.description || "-"))}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    ` : `<div class="field-hint">No registered targets in this Target Group.</div>`;

    const backendPreview = (tg.targets || []).slice(0, 2).map(t =>
      `<span class="color-pill pill-vcn">${escapeHtml(t.target_name || t.target_id)}${t.private_ip && t.private_ip !== "-" ? ` (${escapeHtml(t.private_ip)})` : ""}</span>`
    ).join(" ");

    return `
      <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-aws-lb-item="${escapeAttr(k)}">
        <button type="button" class="vcn-group-header" onclick="toggleAwsLbItem('${escapeAttr(k)}')">
          <div class="vcn-group-left">
            ${chevronSvg()}
            <span class="icon-badge icon-subnet">${vcnIconSvg()}</span>
            <span class="vcn-group-title">${escapeHtml(tg.display_name)}</span>
            <span class="color-pill pill-rt">${escapeHtml(tg.protocol)}:${escapeHtml(String(tg.port ?? "-"))}</span>
            <span class="color-pill pill-subnet">${escapeHtml(tg.target_type)}</span>
            ${backendPreview}
          </div>
          <div class="vcn-group-right">
            <span class="color-pill pill-gw">${tg.healthy_targets || 0} Healthy</span>
            ${tg.unhealthy_targets > 0 ? `<span class="status-pill status-stopped">${tg.unhealthy_targets} Unhealthy</span>` : ""}
            <span class="color-pill pill-neutral">${tg.total_targets || 0} Total</span>
            <span class="color-pill pill-neutral">${escapeHtml(tg.region)}</span>
          </div>
        </button>
        <div class="vcn-group-body">
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;margin-bottom:8px;">
            <div>
              ${awsKvRow("Target Type / Protocol", `${escapeHtml(tg.target_type)} · ${escapeHtml(tg.protocol)}:${escapeHtml(String(tg.port ?? "-"))} (${escapeHtml(tg.protocol_version)})`)}
              ${awsKvRow("VPC / IP Type", `${escapeHtml(tg.vpc_name)} · ${escapeHtml(tg.ip_address_type)}`)}
              ${awsKvRow("Attached Load Balancers", (tg.load_balancer_names || []).length ? escapeHtml(tg.load_balancer_names.join(", ")) : "Unassociated")}
            </div>
            <div>
              ${awsKvRow("Health Check Endpoint", hc.enabled ? `${escapeHtml(hc.protocol)}:${escapeHtml(hc.port)} ${escapeHtml(hc.path)}` : "Disabled")}
              ${awsKvRow("Thresholds / Matcher", `Healthy: ${hc.healthy_threshold ?? "-"} · Unhealthy: ${hc.unhealthy_threshold ?? "-"} · Interval: ${hc.interval_seconds ?? "-"}s · Timeout: ${hc.timeout_seconds ?? "-"}s · Code: ${escapeHtml(hc.matcher)}`)}
            </div>
          </div>
          ${targetsHtml}
        </div>
      </div>
    `;
  }).join("");
  return `<div class="vcn-group-list">${cards}</div>`;
}

function renderAwsTrustStoresView() {
  const items = filterAwsScopedItems(awsLbData.trust_stores, awsLbAccountFilter, awsLbRegionFilter, awsLbSearchFilter, ts =>
    `${ts.trust_store_arn} ${ts.status}`
  );
  if (!items.length) return `<div class="empty-state">No ELBv2 Mutual TLS (mTLS) Trust Stores found in the selected scope.</div>`;

  return `
    <div class="table-wrap">
      <table>
        <thead><tr><th>Trust Store Name</th><th>Trust Store ARN</th><th>CA Certificates</th><th>Revoked Entries / Revocations</th><th>Listener Associations</th><th>Region</th><th>Status</th></tr></thead>
        <tbody>
          ${items.map(ts => {
            const revs = (ts.revocations || []).map(r => `#${r.revocation_id} (${r.revocation_type}: ${r.revoked_entries})`).join(", ") || "-";
            const assocs = (ts.associations || []).length ? (ts.associations || []).map(a => `<code>${escapeHtml(a.resource_arn)}</code>`).join("<br/>") : "None";
            return `
              <tr>
                <td>${escapeHtml(ts.display_name)}</td>
                <td><code>${escapeHtml(ts.trust_store_arn)}</code></td>
                <td><strong>${escapeHtml(String(ts.number_of_ca_certificates ?? 0))}</strong></td>
                <td>${escapeHtml(String(ts.total_revoked_entries ?? 0))} <div class="field-hint">${escapeHtml(revs)}</div></td>
                <td style="font-size:12px;">${assocs}</td>
                <td>${escapeHtml(ts.region)}</td>
                <td>${awsStatePill(ts.status)}</td>
              </tr>
            `;
          }).join("")}
        </tbody>
      </table>
    </div>
  `;
}

// ==================== AWS DATABASES (RDS & AURORA) ====================
let awsDbData = {
  sync_info: { last_sync_at: null, next_sync_at: null, sync_interval_minutes: 5, is_syncing: false, last_error: "", account_results: [] },
  summary: { db_clusters: 0, db_instances: 0, available: 0, multi_az: 0, aurora_pg: 0, pending_maintenance: 0, snapshots: 0 },
  db_clusters: [],
  db_instances: [],
  db_cluster_snapshots: [],
  db_snapshots: []
};
let activeAwsDbTab = sessionStorage.getItem("nmon_aws_db_tab") || "databases";
let awsDbIsSyncing = false;
let awsDbAccountFilter = "ALL";
let awsDbRegionFilter = "ALL";
let awsDbVpcFilter = "ALL";
let awsDbSubnetFilter = "ALL";
let awsDbEngineFilter = "ALL";
let awsDbSearchFilter = "";
let awsSelectedDbKey = "";
let awsDbInnerTabMap = {};
let awsDbExpandedClusters = new Set();
let awsDbSnapKindFilter = "ALL";
let awsSelectedSnapKey = "";

function toggleAwsDbClusterExpand(cid) {
  if (awsDbExpandedClusters.has(cid)) awsDbExpandedClusters.delete(cid);
  else awsDbExpandedClusters.add(cid);
  renderPage(false);
}

function selectAwsDbFilter(kind, value) {
  closeAllDropdowns();
  if (kind === "account") {
    awsDbAccountFilter = value;
    awsDbVpcFilter = "ALL";
    awsDbSubnetFilter = "ALL";
  } else if (kind === "region") {
    awsDbRegionFilter = value;
    awsDbVpcFilter = "ALL";
    awsDbSubnetFilter = "ALL";
  } else if (kind === "vpc") {
    awsDbVpcFilter = value;
    awsDbSubnetFilter = "ALL";
  } else if (kind === "subnet") {
    awsDbSubnetFilter = value;
  } else if (kind === "engine") {
    awsDbEngineFilter = value;
  }
  renderPage(false);
}

function buildAwsDbDropdown(id, kind, selectedValue, options, dotColor) {
  const active = options.find(o => o.value === selectedValue) || options[0] || { label: "All", color: dotColor };
  const optsHtml = options.map(opt => `
    <button type="button" class="graphic-option ${opt.value === selectedValue ? "selected" : ""}" onclick="selectAwsDbFilter('${kind}', '${escapeAttr(opt.value)}')">
      <span class="dot-indicator" style="background-color:${opt.color || dotColor};"></span>
      <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(opt.label)}</span>
      ${opt.value === selectedValue ? `<span style="margin-left:auto;color:var(--accent);">&#10003;</span>` : ""}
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

async function fetchAwsDbData(shouldRender = true) {
  try {
    const res = await fetch(`${API_BASE}/aws/databases`);
    if (res.ok) {
      awsDbData = await res.json();
    }
  } catch (err) {
    // Handled cleanly in UI
  }
  if (shouldRender && activeCloudProvider === "AWS" && currentPage === "Databases") {
    renderPage(false);
  }
}

async function syncAwsDbNow() {
  if (awsDbIsSyncing) return;
  awsDbIsSyncing = true;
  awsApiError = "";
  renderPage(false);
  try {
    const res = await fetch(`${API_BASE}/aws/databases/sync`, { method: "POST" });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `AWS Databases sync failed (${res.status})`);
    }
    awsDbData = await res.json();
  } catch (err) {
    awsApiError = err.message || "Failed to sync AWS RDS & Aurora databases.";
  } finally {
    awsDbIsSyncing = false;
    renderPage(false);
  }
}

function setAwsDbTab(tabId) {
  activeAwsDbTab = tabId;
  sessionStorage.setItem("nmon_aws_db_tab", tabId);
  renderPage(false);
}

function selectAwsDbRow(dbKey) {
  awsSelectedDbKey = (awsSelectedDbKey === dbKey) ? "" : dbKey;
  renderPage(false);
}

function setAwsDbInnerTab(dbKey, tabId) {
  awsDbInnerTabMap[dbKey] = tabId;
  renderPage(false);
}

function _awsDbRolePill(role) {
  const r = String(role || "");
  if (r.includes("Writer") || r.includes("Primary")) return `<span class="color-pill pill-vcn">${escapeHtml(r)}</span>`;
  if (r.includes("Reader") || r.includes("replica")) return `<span class="color-pill pill-subnet">${escapeHtml(r)}</span>`;
  return `<span class="color-pill pill-neutral">${escapeHtml(r || "Instance")}</span>`;
}

function _awsDbEngineLabel(engine, ver) {
  const e = String(engine || "-");
  const v = ver ? ` ${ver}` : "";
  if (e === "aurora-postgresql") return `<span class="color-pill pill-nsg">Aurora PostgreSQL${escapeHtml(v)}</span>`;
  if (e === "aurora-mysql") return `<span class="color-pill pill-rt">Aurora MySQL${escapeHtml(v)}</span>`;
  return `<span class="color-pill pill-neutral">${escapeHtml(e + v)}</span>`;
}

function renderSelectedAwsDbInspector(db) {
  const dbKey = `${db.account_id}:${db.region}:${db.db_identifier}`;
  const activeTab = awsDbInnerTabMap[dbKey] || "connectivity";
  const isAuroraPg = String(db.engine || "").toLowerCase().includes("aurora-postgresql");
  const tabBtn = (id, lbl, cnt = null) => `<button type="button" class="inner-tab ${activeTab === id ? "active" : ""}" onclick="setAwsDbInnerTab('${escapeAttr(dbKey)}','${id}')">${lbl}${cnt !== null ? ` <span class="tab-count">${cnt}</span>` : ""}</button>`;

  let bodyHtml = "";
  if (activeTab === "connectivity") {
    const sgHtml = (db.security_groups || []).length
      ? db.security_groups.map(sg => `<span class="color-pill pill-sec" style="margin:2px 4px 2px 0;">${escapeHtml(sg.name ? `${sg.name} (${sg.id})` : sg.id)} · ${escapeHtml(sg.status)}</span>`).join("")
      : "-";
    const subRows = (db.subnets || []).length
      ? db.subnets.map(s => `<tr><td><code>${escapeHtml(s.subnet_id)}</code></td><td>${escapeHtml(s.az)}</td><td>${awsStatePill(s.status)}</td></tr>`).join("")
      : `<tr><td colspan="3">No subnet details reported by AWS</td></tr>`;
    const memberRows = (db.cluster_members || []).length
      ? db.cluster_members.map(m => `<tr><td><strong>${escapeHtml(m.db_identifier)}</strong></td><td>${_awsDbRolePill(m.role)}</td><td>Tier ${escapeHtml(String(m.promotion_tier ?? "-"))}</td><td>${escapeHtml(m.parameter_group_status || "-")}</td></tr>`).join("")
      : "";

    bodyHtml = `
      <div class="inst-detail-grid">
        <div class="line-section inst-card-net">
          <div class="line-section-head">
            <span style="color:var(--vcn-accent);">Endpoints &amp; Network Access</span>
            ${awsStatePill(db.status)}
          </div>
          <div class="line-kv-list">
            ${awsKvRow("DB Identifier", `<strong>${escapeHtml(db.db_identifier)}</strong>`)}
            ${awsKvRow("Instance Endpoint", db.endpoint ? `<code>${escapeHtml(db.endpoint)}</code>` : "-")}
            ${db.writer_endpoint ? awsKvRow("Cluster Writer Endpoint", `<code>${escapeHtml(db.writer_endpoint)}</code>`) : ""}
            ${db.reader_endpoint ? awsKvRow("Cluster Reader Endpoint", `<code>${escapeHtml(db.reader_endpoint)}</code>`) : ""}
            ${awsKvRow("Port", escapeHtml(String(db.port ?? "-")))}
            ${awsKvRow("Publicly Accessible", db.publicly_accessible ? `<span class="status-pill status-warning">Yes</span>` : `<span class="status-pill status-enabled">No</span>`)}
          </div>
        </div>
        <div class="line-section inst-card-place">
          <div class="line-section-head">
            <span style="color:var(--rt-accent);">VPC, Subnets &amp; Security Groups</span>
            <span class="color-pill pill-neutral">${escapeHtml(db.region || "-")}</span>
          </div>
          <div class="line-kv-list">
            ${awsKvRow("VPC", db.vpc_name ? `${escapeHtml(db.vpc_name)} <span class="field-hint">(${escapeHtml(db.vpc_id)})</span>` : (db.vpc_id || "-"))}
            ${awsKvRow("DB Subnet Group", escapeHtml(db.db_subnet_group || "-"))}
            ${awsKvRow("Security Groups", sgHtml)}
            ${awsKvRow("Region & AZ", escapeHtml(db.region_az || "-"))}
            ${awsKvRow("Multi-AZ", db.multi_az ? `<span class="status-pill status-enabled">Yes</span>` : `<span class="status-pill status-disabled">No</span>`)}
            ${awsKvRow("Certificate Authority", escapeHtml(db.ca_certificate_id || "-"))}
          </div>
        </div>
      </div>
      ${memberRows ? `
        <div class="line-section inst-card-compute" style="margin-top:10px;">
          <div class="line-section-head">
            <span style="color:var(--subnet-accent);">Aurora Cluster Members &amp; Failover Priority</span>
            <span class="color-pill pill-nsg">${db.cluster_members.length} Member(s)</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Aurora Cluster Member</th><th>Role</th><th>Failover Priority</th><th>Parameter Group Status</th></tr></thead>
              <tbody>${memberRows}</tbody>
            </table>
          </div>
        </div>
      ` : ""}
      <div class="line-section inst-card-vol" style="margin-top:10px;">
        <div class="line-section-head">
          <span style="color:var(--vcn-accent);">DB Subnet Group Subnets</span>
          <span class="color-pill pill-neutral">${(db.subnets || []).length} Subnet(s)</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Subnet ID</th><th>Availability Zone</th><th>Status</th></tr></thead>
            <tbody>${subRows}</tbody>
          </table>
        </div>
      </div>
    `;
  } else if (activeTab === "monitoring") {
    const cpuVal = db.cpu_percent !== null && db.cpu_percent !== undefined ? `${db.cpu_percent}%` : "-";
    const connVal = db.db_connections !== null && db.db_connections !== undefined ? `${db.db_connections} connections` : "-";
    const memVal = db.freeable_memory_mb !== null && db.freeable_memory_mb !== undefined ? `${db.freeable_memory_mb} MB` : "-";
    const readVal = db.read_iops !== null && db.read_iops !== undefined ? `${db.read_iops} IOPS` : "-";
    const writeVal = db.write_iops !== null && db.write_iops !== undefined ? `${db.write_iops} IOPS` : "-";
    const freeGbVal = db.free_storage_gb !== null && db.free_storage_gb !== undefined ? `${db.free_storage_gb} GiB` : "-";
    bodyHtml = `
      <div class="inst-detail-grid">
        <div class="line-section inst-card-net">
          <div class="line-section-head">
            <span style="color:var(--vcn-accent);">CloudWatch RDS Telemetry (AWS/RDS)</span>
            <span class="color-pill pill-vcn">${db.metrics_updated_at ? escapeHtml(formatUtc(db.metrics_updated_at)) : "Pending"}</span>
          </div>
          <div class="line-kv-list">
            ${awsKvRow("CPUUtilization", `<span class="color-pill pill-vcn">${escapeHtml(cpuVal)}</span>`)}
            ${awsKvRow("Current Activity (DatabaseConnections)", `<span class="color-pill pill-subnet">${escapeHtml(connVal)}</span>`)}
            ${awsKvRow("FreeableMemory", escapeHtml(memVal))}
            ${awsKvRow("ReadIOPS / WriteIOPS", `${escapeHtml(readVal)} / ${escapeHtml(writeVal)}`)}
            ${awsKvRow("FreeStorageSpace", escapeHtml(freeGbVal))}
          </div>
        </div>
        ${isAuroraPg ? `
          <div class="line-section inst-card-compute">
            <div class="line-section-head">
              <span style="color:var(--nsg-accent);">Aurora PostgreSQL Engine Metrics</span>
              <span class="color-pill pill-nsg">Aurora PostgreSQL</span>
            </div>
            <div class="line-kv-list">
              ${awsKvRow("BufferCacheHitRatio", db.buffer_cache_hit_ratio !== null && db.buffer_cache_hit_ratio !== undefined ? `<span class="color-pill pill-vcn">${db.buffer_cache_hit_ratio}%</span>` : "-")}
              ${awsKvRow("AuroraReplicaLag", db.aurora_replica_lag_ms !== null && db.aurora_replica_lag_ms !== undefined ? `${db.aurora_replica_lag_ms} ms` : "-")}
              ${awsKvRow("CommitLatency", db.commit_latency_ms !== null && db.commit_latency_ms !== undefined ? `${db.commit_latency_ms} ms` : "-")}
              ${awsKvRow("Deadlocks", db.deadlocks !== null && db.deadlocks !== undefined ? String(db.deadlocks) : "-")}
              ${db.serverless_acus !== null && db.serverless_acus !== undefined ? awsKvRow("ServerlessDatabaseCapacity", `<span class="color-pill pill-rt">${db.serverless_acus} ACU</span>`) : ""}
              ${awsKvRow("Performance Insights", db.performance_insights_enabled ? `<span class="status-pill status-enabled">Enabled</span>` : `<span class="status-pill status-disabled">Disabled</span>`)}
            </div>
          </div>
        ` : `
          <div class="line-section inst-card-compute">
            <div class="line-section-head">
              <span style="color:var(--rt-accent);">Enhanced Monitoring &amp; Insights</span>
            </div>
            <div class="line-kv-list">
              ${awsKvRow("Performance Insights", db.performance_insights_enabled ? `<span class="status-pill status-enabled">Enabled</span>` : `<span class="status-pill status-disabled">Disabled</span>`)}
              ${awsKvRow("Enhanced Monitoring Interval", db.monitoring_interval ? `${db.monitoring_interval} sec` : "Disabled")}
            </div>
          </div>
        `}
      </div>
    `;
  } else if (activeTab === "config") {
    const pgHtml = (db.parameter_groups || []).map(p => `<span class="color-pill pill-neutral">${escapeHtml(p.name)} (${escapeHtml(p.status)})</span>`).join(" ") || "-";
    bodyHtml = `
      <div class="inst-detail-grid">
        <div class="line-section inst-card-compute">
          <div class="line-section-head">
            <span style="color:var(--rt-accent);">Engine &amp; Compute Class</span>
            ${_awsDbEngineLabel(db.engine, db.engine_version)}
          </div>
          <div class="line-kv-list">
            ${awsKvRow("Engine & Version", `${escapeHtml(db.engine)} ${escapeHtml(db.engine_version)}`)}
            ${awsKvRow("DB Instance Class / Size", escapeHtml(db.size_display || "-"))}
            ${db.cluster_id ? awsKvRow("Aurora Cluster ID", `${escapeHtml(db.cluster_id)} (${escapeHtml(db.cluster_status || "-")})`) : ""}
            ${db.serverless_v2_scaling ? awsKvRow("Serverless v2 Scaling", `${db.serverless_v2_scaling.min_capacity} – ${db.serverless_v2_scaling.max_capacity} ACU`) : ""}
            ${awsKvRow("Parameter Group(s)", pgHtml)}
          </div>
        </div>
        <div class="line-section inst-card-vol">
          <div class="line-section-head">
            <span style="color:var(--vcn-accent);">Security, Encryption &amp; Metadata</span>
          </div>
          <div class="line-kv-list">
            ${awsKvRow("Storage Encrypted", db.storage_encrypted ? `<span class="status-pill status-enabled">Encrypted</span>` : `<span class="status-pill status-disabled">Not Encrypted</span>`)}
            ${awsKvRow("IAM DB Auth", db.iam_auth_enabled ? `<span class="status-pill status-enabled">Enabled</span>` : `<span class="status-pill status-disabled">Disabled</span>`)}
            ${awsKvRow("Deletion Protection", db.deletion_protection ? `<span class="status-pill status-enabled">Enabled</span>` : `<span class="status-pill status-disabled">Disabled</span>`)}
            ${awsKvRow("Created Time", db.instance_create_time ? escapeHtml(formatUtc(db.instance_create_time)) : "-")}
            ${awsKvRow("ARN", `<code>${escapeHtml(db.arn || "-")}</code>`)}
          </div>
        </div>
      </div>
    `;
  } else {
    const maintRows = (db.pending_maintenance || []).length
      ? db.pending_maintenance.map(m => `<tr><td><strong>${escapeHtml(m.action)}</strong></td><td>${escapeHtml(m.description || "-")}</td><td>${escapeHtml(m.opt_in_status || "-")}</td><td>${escapeHtml(m.auto_applied_after || m.forced_apply_date || "-")}</td></tr>`).join("")
      : `<tr><td colspan="4">No pending AWS maintenance actions.</td></tr>`;
    const recRows = (db.recommendations || []).length
      ? db.recommendations.map(r => `<tr><td>${escapeHtml(r.type || "-")}</td><td>${escapeHtml(r.severity || "-")}</td><td>${escapeHtml(r.description || "-")}</td><td>${escapeHtml(r.status || "-")}</td></tr>`).join("")
      : `<tr><td colspan="4">No active AWS RDS recommendations for this resource.</td></tr>`;
    bodyHtml = `
      <div class="line-section inst-card-net" style="margin-bottom:10px;">
        <div class="line-section-head">
          <span style="color:var(--vcn-accent);">Backup &amp; Maintenance Windows</span>
        </div>
        <div class="line-kv-list">
          ${awsKvRow("Backup Retention", db.backup_retention_period !== null && db.backup_retention_period !== undefined ? `${db.backup_retention_period} day(s)` : "-")}
          ${awsKvRow("Preferred Backup Window", escapeHtml(db.preferred_backup_window || "-"))}
          ${awsKvRow("Preferred Maintenance Window", escapeHtml(db.preferred_maintenance_window || "-"))}
          ${awsKvRow("Latest Restorable Time", db.latest_restorable_time ? escapeHtml(formatUtc(db.latest_restorable_time)) : "-")}
        </div>
      </div>
      <div class="line-section inst-card-place" style="margin-bottom:10px;">
        <div class="line-section-head"><span style="color:var(--rt-accent);">Pending Maintenance Actions</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Action</th><th>Description</th><th>Opt-In Status</th><th>Apply Date</th></tr></thead>
            <tbody>${maintRows}</tbody>
          </table>
        </div>
      </div>
      <div class="line-section inst-card-vol">
        <div class="line-section-head"><span style="color:var(--subnet-accent);">AWS RDS Recommendations</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Type</th><th>Severity</th><th>Description</th><th>Status</th></tr></thead>
            <tbody>${recRows}</tbody>
          </table>
        </div>
      </div>
    `;
  }

  return `
    <div class="vcn-group-card expanded" style="margin-top:12px;border-left:4px solid var(--vcn-accent);box-shadow:var(--shadow);">
      <div class="vcn-group-header" style="cursor:default;">
        <div class="vcn-group-left">
          <span class="vcn-group-title">Selected DB: ${escapeHtml(db.db_identifier)}</span>
          ${_awsDbRolePill(db.role)}
          ${_awsDbEngineLabel(db.engine, db.engine_version)}
          ${awsStatePill(db.status)}
        </div>
        <div class="vcn-group-right">
          <button type="button" class="btn-secondary" style="padding:4px 12px;font-size:12.5px;" onclick="selectAwsDbRow('${escapeAttr(dbKey)}')">Close Inspector</button>
        </div>
      </div>
      <div class="vcn-group-body" style="padding:12px 14px;">
        <div class="inner-tabs" style="margin-bottom:12px;">
          ${tabBtn("connectivity", "Connectivity & Security")}
          ${tabBtn("monitoring", isAuroraPg ? "Monitoring (Aurora PG & CloudWatch)" : "Monitoring (CloudWatch)")}
          ${tabBtn("config", "Configuration & Storage")}
          ${tabBtn("maintenance", "Maintenance & Recommendations", (db.pending_maintenance || []).length + (db.recommendations || []).length)}
        </div>
        ${bodyHtml}
      </div>
    </div>
  `;
}

function renderAwsDatabasesModule(container, stageClass) {
  const si = awsDbData.sync_info || {};
  const sum = awsDbData.summary || {};
  const dbsAll = awsDbData.db_instances || [];
  const clustersAll = awsDbData.db_clusters || [];
  const snapsAll = (awsDbData.db_cluster_snapshots || []).concat(awsDbData.db_snapshots || []);

  const acctOptions = [
    { value: "ALL", label: "All Accounts", color: "#ff9900" },
    ...Array.from(new Set(dbsAll.concat(clustersAll, snapsAll).map(x => `${x.account_id}::${x.account_label || x.account_id}`))).sort().map(o => {
      const [id, lbl] = o.split("::");
      return { value: id, label: lbl === id ? `AWS-${id}` : `${lbl} (${id})`, color: "#ff9900" };
    })
  ];
  const regOptions = [
    { value: "ALL", label: "All Regions", color: "#0ea5e9" },
    ...Array.from(new Set(dbsAll.concat(clustersAll, snapsAll).map(x => x.region).filter(Boolean))).sort().map(r => ({ value: r, label: r, color: "#0ea5e9" }))
  ];
  const engOptions = [
    { value: "ALL", label: "All Engines", color: "#8b5cf6" },
    ...Array.from(new Set(dbsAll.concat(clustersAll, snapsAll).map(x => x.engine).filter(Boolean))).sort().map(e => ({ value: e, label: e, color: "#8b5cf6" }))
  ];

  const filteredDbs = filterAwsScopedItems(dbsAll, awsDbAccountFilter, awsDbRegionFilter, awsDbSearchFilter, d =>
    `${d.db_identifier} ${d.engine} ${d.role} ${d.vpc_name} ${d.vpc_id} ${d.region_az} ${d.cluster_id || ""}`
  ).filter(d => {
    if (awsDbEngineFilter !== "ALL" && d.engine !== awsDbEngineFilter) return false;
    if (awsDbVpcFilter !== "ALL" && d.vpc_id !== awsDbVpcFilter) return false;
    if (awsDbSubnetFilter !== "ALL" && !(d.subnets || []).some(s => (typeof s === "string" ? s : s.subnet_id) === awsDbSubnetFilter)) return false;
    return true;
  });

  const filteredClusters = filterAwsScopedItems(clustersAll, awsDbAccountFilter, awsDbRegionFilter, awsDbSearchFilter, c =>
    `${c.db_cluster_identifier} ${c.engine} ${c.endpoint} ${c.reader_endpoint} ${c.vpc_name || ""}`
  ).filter(c => {
    if (awsDbEngineFilter !== "ALL" && c.engine !== awsDbEngineFilter) return false;
    if (awsDbVpcFilter !== "ALL" && c.vpc_id && c.vpc_id !== awsDbVpcFilter) return false;
    return true;
  });

  const filteredSnaps = filterAwsScopedItems(snapsAll, awsDbAccountFilter, awsDbRegionFilter, awsDbSearchFilter, s =>
    `${s.snapshot_identifier} ${s.source_identifier} ${s.snapshot_kind} ${s.snapshot_type} ${s.engine} ${s.vpc_name || ""} ${s.vpc_id || ""}`
  ).filter(s => (awsDbEngineFilter === "ALL" || s.engine === awsDbEngineFilter) && (
    awsDbSnapKindFilter === "ALL" ||
    (awsDbSnapKindFilter === "cluster" && s.snapshot_kind === "Cluster Snapshot") ||
    (awsDbSnapKindFilter === "instance" && s.snapshot_kind === "DB Instance Snapshot") ||
    (awsDbSnapKindFilter === "manual" && String(s.snapshot_type || "").toLowerCase() === "manual") ||
    (awsDbSnapKindFilter === "automated" && String(s.snapshot_type || "").toLowerCase() === "automated")
  ));

  const selectedDb = filteredDbs.find(d => `${d.account_id}:${d.region}:${d.db_identifier}` === awsSelectedDbKey) || null;

  // Build hierarchical rows (Aurora Cluster parent -> nested Writer/Reader DB instance children, plus standalone RDS instances)
  const clusterMap = new Map();
  filteredClusters.forEach(c => clusterMap.set(`${c.account_id}:${c.region}:${c.db_cluster_identifier}`, { cluster: c, instances: [] }));
  const standaloneDbs = [];
  filteredDbs.forEach(d => {
    const ck = d.cluster_id ? `${d.account_id}:${d.region}:${d.cluster_id}` : "";
    if (ck && clusterMap.has(ck)) {
      clusterMap.get(ck).instances.push(d);
    } else {
      standaloneDbs.push(d);
    }
  });

  const renderDbRow = (d, isChild = false) => {
    const dbKey = `${d.account_id}:${d.region}:${d.db_identifier}`;
    const isSel = awsSelectedDbKey === dbKey;
    const cpuTxt = d.cpu_percent !== null && d.cpu_percent !== undefined ? `${d.cpu_percent}%` : "-";
    const actTxt = d.current_activity !== null && d.current_activity !== undefined ? `${d.current_activity} conn` : "-";
    const recCnt = Number(d.recommendations_count || 0);
    const recTxt = recCnt > 0 ? `<span class="status-pill status-warning">${recCnt} Rec</span>` : "0";
    const maintPill = (d.pending_maintenance || []).length > 0
      ? `<span class="status-pill status-warning">${escapeHtml(d.maintenance_display)}</span>`
      : `<span class="field-hint">${escapeHtml(d.maintenance_display || "None")}</span>`;
    return `
      <tr style="cursor:pointer;${isSel ? "background:var(--bg-card-tint);" : ""}" onclick="selectAwsDbRow('${escapeAttr(dbKey)}')">
        <td style="${isChild ? "padding-left:28px;border-left:3px solid var(--vcn-accent);" : ""}">
          ${isChild ? `<span style="color:var(--text-muted);margin-right:4px;">└─</span>` : ""}
          <span style="display:inline-flex;align-items:center;gap:6px;">
            <span style="display:inline-flex;transition:transform 0.18s ease;transform:rotate(${isSel ? "90deg" : "0deg"});color:var(--text-muted);">${chevronSvg()}</span>
            <span style="color:var(--text-primary);font-weight:400;">${escapeHtml(d.db_identifier)}</span>
          </span>
        </td>
        <td>${awsStatePill(d.status)}</td>
        <td>${_awsDbRolePill(d.role)}</td>
        <td>${_awsDbEngineLabel(d.engine, d.engine_version)}</td>
        <td style="font-size:13.5px;white-space:nowrap;">${escapeHtml(d.region_az || d.region || "-")}</td>
        <td style="font-size:13.5px;white-space:nowrap;"><span class="color-pill pill-neutral">${escapeHtml(d.size_display || d.db_instance_class || "-")}</span></td>
        <td style="font-size:13.5px;">${recTxt}</td>
        <td><span class="color-pill pill-vcn">${escapeHtml(cpuTxt)}</span></td>
        <td><span class="color-pill pill-subnet">${escapeHtml(actTxt)}</span></td>
        <td>${maintPill}</td>
        <td style="font-size:13.5px;white-space:nowrap;">${escapeHtml(d.vpc_name || d.vpc_id || "-")}</td>
        <td>${d.multi_az ? `<span class="status-pill status-enabled">Yes</span>` : `<span class="status-pill status-disabled">No</span>`}</td>
      </tr>
    `;
  };

  const hierarchyRowsHtml = [];
  clusterMap.forEach(({ cluster: c, instances: kids }, ck) => {
    const isExp = !awsDbExpandedClusters.has(`collapsed:${ck}`);
    const azCount = (c.availability_zones || []).length;
    const clSize = c.serverless_v2_scaling
      ? `Serverless v2 (${c.serverless_v2_scaling.min_capacity ?? "-"}–${c.serverless_v2_scaling.max_capacity ?? "-"} ACU)`
      : `${c.members_count || kids.length} Instance(s)`;
    const clMaint = (c.pending_maintenance || []).length > 0
      ? `<span class="status-pill status-warning">${c.pending_maintenance.length} Action</span>`
      : `<span class="field-hint">None</span>`;
    const clRecs = (c.recommendations || []).length;
    hierarchyRowsHtml.push(`
      <tr style="background:var(--bg-card-tint);cursor:pointer;" onclick="toggleAwsDbClusterExpand('collapsed:${escapeAttr(ck)}')">
        <td>
          <span style="display:inline-flex;align-items:center;gap:6px;">
            <span style="display:inline-flex;transition:transform 0.18s ease;transform:rotate(${isExp ? "90deg" : "0deg"});color:var(--text-muted);">${chevronSvg()}</span>
            <span style="color:var(--text-primary);font-weight:400;">${escapeHtml(c.db_cluster_identifier)}</span>
            <span class="field-hint">(${kids.length})</span>
          </span>
        </td>
        <td>${awsStatePill(c.status)}</td>
        <td><span class="color-pill pill-nsg">Regional cluster</span></td>
        <td>${_awsDbEngineLabel(c.engine, c.engine_version)}</td>
        <td style="font-size:13.5px;white-space:nowrap;">${escapeHtml(c.region)} (${azCount} AZs)</td>
        <td style="font-size:13.5px;white-space:nowrap;"><span class="color-pill pill-neutral">${escapeHtml(clSize)}</span></td>
        <td style="font-size:13.5px;">${clRecs > 0 ? `<span class="status-pill status-warning">${clRecs} Rec</span>` : "0"}</td>
        <td>-</td>
        <td>-</td>
        <td>${clMaint}</td>
        <td style="font-size:13.5px;white-space:nowrap;">${escapeHtml(c.vpc_name || c.vpc_id || "-")}</td>
        <td>${c.multi_az ? `<span class="status-pill status-enabled">Yes</span>` : `<span class="status-pill status-disabled">No</span>`}</td>
      </tr>
    `);
    if (isExp) {
      kids.forEach(k => hierarchyRowsHtml.push(renderDbRow(k, true)));
    }
  });
  standaloneDbs.forEach(d => hierarchyRowsHtml.push(renderDbRow(d, false)));

  const dbTableHtml = !hierarchyRowsHtml.length
    ? `<div class="empty-state">No AWS RDS or Aurora databases found in your synced AWS account(s). Click Sync Now after creating a database in AWS.</div>`
    : `
      <div class="vcn-group-card expanded" style="border-left:1px solid var(--border-color);box-shadow:var(--shadow);">
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>DB identifier</th>
                <th>Status</th>
                <th>Role</th>
                <th>Engine</th>
                <th>Region &amp; AZ</th>
                <th>Size</th>
                <th>Recommendations</th>
                <th>CPU</th>
                <th>Current activity</th>
                <th>Maintenance</th>
                <th>VPC</th>
                <th>Multi-AZ</th>
              </tr>
            </thead>
            <tbody>${hierarchyRowsHtml.join("")}</tbody>
          </table>
        </div>
      </div>
      ${selectedDb ? renderSelectedAwsDbInspector(selectedDb) : `<div class="field-hint" style="margin-top:8px;">Click any DB instance row above to inspect Aurora PostgreSQL / RDS endpoints, CloudWatch metrics, security groups, and maintenance details.</div>`}
    `;

  const clustersTableHtml = !filteredClusters.length
    ? `<div class="empty-state">No AWS Aurora DB clusters found in the selected scope.</div>`
    : `
      <div class="vcn-group-card expanded" style="border-left:1px solid var(--border-color);box-shadow:var(--shadow);">
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Cluster Identifier</th>
                <th>Status</th>
                <th>Engine &amp; Version</th>
                <th>Writer Endpoint</th>
                <th>Reader Endpoint</th>
                <th>Members</th>
                <th>VPC</th>
                <th>Region &amp; AZs</th>
                <th>Multi-AZ</th>
              </tr>
            </thead>
            <tbody>
              ${filteredClusters.map(c => `
                <tr>
                  <td><strong>${escapeHtml(c.db_cluster_identifier)}</strong></td>
                  <td>${awsStatePill(c.status)}</td>
                  <td>${_awsDbEngineLabel(c.engine, c.engine_version)}</td>
                  <td><code>${escapeHtml(c.endpoint || "-")}:${escapeHtml(String(c.port || ""))}</code></td>
                  <td><code>${escapeHtml(c.reader_endpoint || "-")}</code></td>
                  <td>${escapeHtml(String(c.members_count || 0))} instance(s)</td>
                  <td style="font-size:12.5px;">${escapeHtml(c.vpc_name || c.vpc_id || "-")}</td>
                  <td style="font-size:12.5px;">${escapeHtml(c.region)} (${escapeHtml((c.availability_zones || []).join(", "))})</td>
                  <td>${c.multi_az ? `<span class="status-pill status-enabled">Yes</span>` : `<span class="status-pill status-disabled">No</span>`}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;

  const snapKindBtn = (k, lbl) => `<button type="button" class="inner-tab ${awsDbSnapKindFilter === k ? "active" : ""}" onclick="awsDbSnapKindFilter='${k}';renderPage(false);">${lbl}</button>`;

  const snapshotsTableHtml = `
    <div class="inner-tabs" style="margin-bottom:4px;">
      ${snapKindBtn("ALL", `All (${snapsAll.length})`)}
      ${snapKindBtn("cluster", "Cluster Snapshots")}
      ${snapKindBtn("instance", "DB Instance Snapshots")}
      ${snapKindBtn("manual", "Manual")}
      ${snapKindBtn("automated", "Automated")}
    </div>
    ${!filteredSnaps.length
      ? `<div class="empty-state">No AWS RDS or Aurora snapshots found in the selected scope. Click Sync Now after creating a snapshot in AWS.</div>`
      : `<div class="vcn-group-list">
          ${filteredSnaps.map(s => {
            const sKey = `${s.account_id}:${s.region}:${s.snapshot_kind}:${s.snapshot_identifier}`;
            const isSel = awsSelectedSnapKey === sKey;
            const storTxt = s.allocated_storage_gb ? `${s.allocated_storage_gb} GiB ${s.storage_type || ""}`.trim() : (s.storage_type || "-");
            const typePill = String(s.snapshot_type || "").toLowerCase() === "manual" ? "pill-vcn" : "pill-neutral";
            return `
              <div class="vcn-group-card inst-flat-card ${isSel ? "expanded" : ""}">
                <button type="button" class="vcn-group-header" onclick="awsSelectedSnapKey=(awsSelectedSnapKey==='${escapeAttr(sKey)}'?'':'${escapeAttr(sKey)}');renderPage(false);">
                  <div class="vcn-group-left">
                    ${chevronSvg()}
                    <span class="vcn-group-title" style="color:var(--text-primary);font-weight:400;">${escapeHtml(s.snapshot_identifier)}</span>
                    <span class="color-pill ${s.snapshot_kind === "Cluster Snapshot" ? "pill-nsg" : "pill-rt"}">${escapeHtml(s.snapshot_kind)}</span>
                    <span class="color-pill ${typePill}">${escapeHtml(s.snapshot_type || "-")}</span>
                    ${_awsDbEngineLabel(s.engine, s.engine_version)}
                  </div>
                  <div class="vcn-group-right">
                    <span class="color-pill pill-neutral">${escapeHtml(s.source_identifier || "-")}</span>
                    <span class="color-pill pill-neutral">${escapeHtml(storTxt)}</span>
                    <span class="color-pill pill-vcn">${s.percent_progress !== null && s.percent_progress !== undefined ? `${s.percent_progress}%` : "-"}</span>
                    <span class="color-pill pill-subnet">${escapeHtml(s.region)}</span>
                    ${awsStatePill(s.status)}
                  </div>
                </button>
                ${isSel ? `
                  <div class="vcn-group-body">
                    <div class="inst-detail-grid">
                      <div class="line-section inst-card-net">
                        <div class="line-section-head"><span style="color:var(--vcn-accent);">Snapshot Metadata</span></div>
                        <div class="line-kv-list">
                          ${awsKvRow("Snapshot ARN", `<code>${escapeHtml(s.arn || "-")}</code>`)}
                          ${awsKvRow("Source Cluster / DB", escapeHtml(s.source_identifier || "-"))}
                          ${awsKvRow("Engine & Version", `${escapeHtml(s.engine)} ${escapeHtml(s.engine_version)}`)}
                          ${awsKvRow("VPC / Region & AZ", `${escapeHtml(s.vpc_name || s.vpc_id || "-")} · ${escapeHtml(s.region)}${s.availability_zone && s.availability_zone !== s.region ? ` (${escapeHtml(s.availability_zone)})` : ""}`)}
                          ${awsKvRow("Master Username / Port", `${escapeHtml(s.master_username || "-")} · Port ${escapeHtml(String(s.port ?? "-"))}`)}
                          ${awsKvRow("IAM DB Authentication", s.iam_auth_enabled ? "Enabled" : "Disabled")}
                        </div>
                      </div>
                      <div class="line-section inst-card-vol">
                        <div class="line-section-head"><span style="color:var(--rt-accent);">Storage, Encryption &amp; Copy Source</span></div>
                        <div class="line-kv-list">
                          ${awsKvRow("Storage Size & Type", escapeHtml(storTxt))}
                          ${awsKvRow("Encrypted", s.encrypted ? "Yes" : "No")}
                          ${s.kms_key_id ? awsKvRow("KMS Key ID", `<code>${escapeHtml(s.kms_key_id)}</code>`) : ""}
                          ${s.source_snapshot_arn ? awsKvRow("Copied From Snapshot ARN", `<code>${escapeHtml(s.source_snapshot_arn)}</code>`) : ""}
                          ${awsKvRow("Created Time", s.snapshot_create_time ? escapeHtml(formatUtc(s.snapshot_create_time)) : "-")}
                        </div>
                      </div>
                    </div>
                  </div>
                ` : ""}
              </div>
            `;
          }).join("")}
        </div>`}
  `;

  container.innerHTML = `
    <div class="${stageClass}" style="display:flex;flex-direction:column;gap:12px;">
      <div class="sync-bar">
        <div class="sync-meta">
          <span class="sync-chip"><span class="dot-indicator" style="background:${si.last_error ? "#d97706" : "#10b981"};"></span>Last Sync: ${si.last_sync_at ? escapeHtml(formatUtc(si.last_sync_at)) : "Never"}</span>
        </div>
        <div class="sync-controls">
          <button type="button" class="btn-primary" onclick="syncAwsDbNow()" ${awsDbIsSyncing ? "disabled" : ""}>${awsDbIsSyncing ? "Syncing..." : "Sync Databases"}</button>
        </div>
      </div>

      ${awsApiError ? `<div class="alert-error">${escapeHtml(awsApiError)}</div>` : ""}
      ${si.last_error ? `<div class="alert-error">${escapeHtml(si.last_error)}</div>` : ""}

      <div class="fw-kpi-grid" style="grid-template-columns:repeat(auto-fit,minmax(170px,1fr));">
        <div class="fw-kpi-card"><div><div class="lb-kpi-label">Databases</div><div class="lb-kpi-value">${sum.db_instances ?? dbsAll.length}</div></div><span class="color-pill pill-vcn">RDS / Aurora</span></div>
        <div class="fw-kpi-card"><div><div class="lb-kpi-label">Aurora Clusters</div><div class="lb-kpi-value">${sum.db_clusters ?? clustersAll.length}</div></div><span class="color-pill pill-nsg">Clusters</span></div>
        <div class="fw-kpi-card"><div><div class="lb-kpi-label">Aurora PostgreSQL</div><div class="lb-kpi-value">${sum.aurora_pg ?? 0}</div></div><span class="color-pill pill-subnet">PostgreSQL</span></div>
        <div class="fw-kpi-card"><div><div class="lb-kpi-label">Snapshots</div><div class="lb-kpi-value">${sum.snapshots ?? snapsAll.length}</div></div><span class="color-pill pill-rt">RDS Backups</span></div>
        <div class="fw-kpi-card"><div><div class="lb-kpi-label">Available</div><div class="lb-kpi-value" style="color:#16a34a;">${sum.available ?? 0}</div></div><span class="status-pill status-enabled">Healthy</span></div>
      </div>

      <div class="net-tabs">
        <button type="button" class="net-tab ${activeAwsDbTab === "databases" ? "active" : ""}" onclick="setAwsDbTab('databases')"><span>Databases</span><span class="tab-count">${filteredDbs.length}</span></button>
        <button type="button" class="net-tab ${activeAwsDbTab === "clusters" ? "active" : ""}" onclick="setAwsDbTab('clusters')"><span>Aurora Clusters</span><span class="tab-count">${filteredClusters.length}</span></button>
        <button type="button" class="net-tab ${activeAwsDbTab === "snapshots" ? "active" : ""}" onclick="setAwsDbTab('snapshots')"><span>Snapshots</span><span class="tab-count">${filteredSnaps.length}</span></button>
      </div>

      <div class="filter-bar" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
        ${buildAwsDbDropdown("awsDbAcct", "account", awsDbAccountFilter, acctOptions, "#ff9900")}
        ${buildAwsDbDropdown("awsDbReg", "region", awsDbRegionFilter, regOptions, "#0ea5e9")}
        ${buildAwsDbDropdown("awsDbVpc", "vpc", awsDbVpcFilter, [
          { value: "ALL", label: "All VPCs", color: "#ff9900" },
          ...Array.from(new Set(dbsAll.map(d => d.vpc_id).filter(Boolean))).sort().map(vid => {
            const vObj = (awsVpcData.vpcs || []).find(v => v.vpc_id === vid);
            return { value: vid, label: vObj ? `${vObj.display_name} (${vid})` : vid, color: "#ff9900" };
          })
        ], "#ff9900")}
        ${buildAwsDbDropdown("awsDbSub", "subnet", awsDbSubnetFilter, [
          { value: "ALL", label: "All Subnets", color: "#0f766e" },
          ...(awsVpcData.subnets || []).filter(s => (awsDbAccountFilter === "ALL" || _awsMatchesAccount(s, awsDbAccountFilter)) && (awsDbRegionFilter === "ALL" || s.region === awsDbRegionFilter) && (awsDbVpcFilter === "ALL" || s.vpc_id === awsDbVpcFilter)).map(s => ({ value: s.subnet_id, label: (s.display_name && s.display_name !== s.subnet_id) ? s.display_name : s.subnet_id, color: "#0f766e" }))
        ], "#0f766e")}
        ${buildAwsDbDropdown("awsDbEng", "engine", awsDbEngineFilter, engOptions, "#8b5cf6")}
        <input type="text" class="filter-input" style="min-width:260px;" placeholder="Search DB identifier, snapshot, engine, VPC, cluster..." value="${escapeAttr(awsDbSearchFilter)}" oninput="awsDbSearchFilter=this.value;renderPage(false);" />
      </div>

      ${activeAwsDbTab === "clusters" ? clustersTableHtml : (activeAwsDbTab === "snapshots" ? snapshotsTableHtml : dbTableHtml)}
    </div>
  `;
}

// ==================== AWS CUSTOMER CONNECTIVITY (VPN & TRANSIT GATEWAY) ====================
let awsCcData = {
  sync_info: { last_sync_at: null, next_sync_at: null, sync_interval_minutes: 5, is_syncing: false, last_error: "", account_results: [] },
  summary: {
    customer_gateways: 0, vpn_gateways: 0, vpn_concentrators: 0, vpn_connections: 0,
    vpn_tunnels_up: 0, vpn_tunnels_total: 0, client_vpn_endpoints: 0,
    transit_gateways: 0, tgw_attachments: 0, tgw_policy_tables: 0,
    tgw_route_tables: 0, tgw_multicast_domains: 0, tgw_metering_policies: 0
  },
  customer_gateways: [],
  vpn_gateways: [],
  vpn_concentrators: [],
  vpn_connections: [],
  client_vpn_endpoints: [],
  transit_gateways: [],
  tgw_attachments: [],
  tgw_policy_tables: [],
  tgw_route_tables: [],
  tgw_multicast_domains: [],
  tgw_metering_policies: []
};
let activeAwsCcMainTab = sessionStorage.getItem("nmon_aws_cc_main") || "vpn";
let activeAwsCcVpnSub = sessionStorage.getItem("nmon_aws_cc_vpn_sub") || "cgw";
let activeAwsCcTgwSub = sessionStorage.getItem("nmon_aws_cc_tgw_sub") || "tgw";
let awsCcIsSyncing = false;
let awsCcAccountFilter = "ALL";
let awsCcRegionFilter = "ALL";
let awsCcSearchFilter = "";
let awsCcExpandedVpnId = "";
let awsCcExpandedRtId = "";

async function fetchAwsCcData(shouldRender = true) {
  try {
    const res = await fetch(`${API_BASE}/aws/connectivity`);
    if (res.ok) awsCcData = await res.json();
  } catch (err) {
    // Handled cleanly in UI
  }
  if (shouldRender && activeCloudProvider === "AWS" && currentPage === "Customer Connectivity") {
    renderPage(false);
  }
}

async function syncAwsCcNow() {
  if (awsCcIsSyncing) return;
  awsCcIsSyncing = true;
  awsApiError = "";
  renderPage(false);
  try {
    const res = await fetch(`${API_BASE}/aws/connectivity/sync`, { method: "POST" });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `AWS Connectivity sync failed (${res.status})`);
    }
    awsCcData = await res.json();
  } catch (err) {
    awsApiError = err.message || "Failed to sync AWS Customer Connectivity.";
  } finally {
    awsCcIsSyncing = false;
    renderPage(false);
  }
}

function selectAwsCcFilter(kind, val) {
  closeAllDropdowns();
  if (kind === "account") awsCcAccountFilter = val;
  else if (kind === "region") awsCcRegionFilter = val;
  renderPage(false);
}

function buildAwsCcDropdown(id, kind, selectedValue, options, dotColor) {
  const active = options.find(o => o.value === selectedValue) || options[0] || { label: "All", color: dotColor };
  const optsHtml = options.map(opt => `
    <button type="button" class="graphic-option ${opt.value === selectedValue ? "selected" : ""}" onclick="selectAwsCcFilter('${kind}', '${escapeAttr(opt.value)}')">
      <span class="dot-indicator" style="background-color:${opt.color || dotColor};"></span>
      <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(opt.label)}</span>
      ${opt.value === selectedValue ? `<span style="margin-left:auto;color:var(--accent);">&#10003;</span>` : ""}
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

function renderAwsConnectivityModule(container, stageClass) {
  const si = awsCcData.sync_info || {};
  const sum = awsCcData.summary || {};
  const filterFn = (arr, extraTextFn) => filterAwsScopedItems(arr || [], awsCcAccountFilter, awsCcRegionFilter, awsCcSearchFilter, extraTextFn);

  const allItems = [].concat(
    awsCcData.customer_gateways || [],
    awsCcData.vpn_gateways || [],
    awsCcData.vpn_concentrators || [],
    awsCcData.vpn_connections || [],
    awsCcData.client_vpn_endpoints || [],
    awsCcData.transit_gateways || [],
    awsCcData.tgw_attachments || [],
    awsCcData.tgw_policy_tables || [],
    awsCcData.tgw_route_tables || [],
    awsCcData.tgw_multicast_domains || [],
    awsCcData.tgw_metering_policies || []
  );
  const acctMap = new Map();
  (typeof awsAccounts !== "undefined" ? awsAccounts : []).forEach(a => {
    const aid = a.account_id || a.id;
    const lbl = a.account_label || a.account_name || a.label || "";
    if (aid) acctMap.set(aid, lbl ? `${lbl} (${aid})` : `AWS-${aid}`);
  });
  allItems.forEach(x => {
    if (x.account_id && !acctMap.has(x.account_id)) {
      acctMap.set(x.account_id, x.account_label ? `${x.account_label} (${x.account_id})` : `AWS-${x.account_id}`);
    }
  });
  const acctOptions = [
    { value: "ALL", label: "All Accounts", color: "#ff9900" },
    ...Array.from(acctMap.entries()).sort((a, b) => a[1].localeCompare(b[1])).map(([id, label]) => ({ value: id, label, color: "#ff9900" }))
  ];
  const regOptions = [
    { value: "ALL", label: "All Regions", color: "#0ea5e9" },
    ...Array.from(new Set(allItems.map(x => x.region).filter(Boolean))).sort().map(r => ({ value: r, label: r, color: "#0ea5e9" }))
  ];

  const cgws = filterFn(awsCcData.customer_gateways, x => `${x.customer_gateway_id} ${x.ip_address} ${x.bgp_asn}`);
  const vgws = filterFn(awsCcData.vpn_gateways, x => `${x.vpn_gateway_id} ${x.amazon_side_asn}`);
  const concs = filterFn(awsCcData.vpn_concentrators, x => `${x.vpn_concentrator_id} ${x.transit_gateway_id}`);
  const vpns = filterFn(awsCcData.vpn_connections, x => `${x.vpn_connection_id} ${x.customer_gateway_id} ${x.vpn_gateway_id} ${x.transit_gateway_id}`);
  const cvpns = filterFn(awsCcData.client_vpn_endpoints, x => `${x.client_vpn_endpoint_id} ${x.client_cidr_block} ${x.vpc_name}`);

  const tgws = filterFn(awsCcData.transit_gateways, x => `${x.transit_gateway_id} ${x.amazon_side_asn} ${x.description}`);
  const atts = filterFn(awsCcData.tgw_attachments, x => `${x.transit_gateway_attachment_id} ${x.transit_gateway_name} ${x.resource_type} ${x.resource_id} ${x.resource_name}`);
  const pts = filterFn(awsCcData.tgw_policy_tables, x => `${x.policy_table_id} ${x.transit_gateway_name}`);
  const rts = filterFn(awsCcData.tgw_route_tables, x => `${x.route_table_id} ${x.transit_gateway_name}`);
  const mcs = filterFn(awsCcData.tgw_multicast_domains, x => `${x.multicast_domain_id} ${x.transit_gateway_name}`);
  const mps = filterFn(awsCcData.tgw_metering_policies, x => `${x.metering_policy_id} ${x.transit_gateway_name}`);

  const vpnTotal = cgws.length + vgws.length + concs.length + vpns.length + cvpns.length;
  const tgwTotal = tgws.length + atts.length + pts.length + rts.length + mcs.length + mps.length;

  let subContentHtml = "";
  if (activeAwsCcMainTab === "vpn") {
    const subTabBtn = (id, lbl, cnt) => `<button type="button" class="inner-tab ${activeAwsCcVpnSub === id ? "active" : ""}" onclick="activeAwsCcVpnSub='${id}';sessionStorage.setItem('nmon_aws_cc_vpn_sub','${id}');renderPage(false);">${lbl} <span class="tab-count">${cnt}</span></button>`;
    let tblHtml = "";

    if (activeAwsCcVpnSub === "cgw") {
      tblHtml = !cgws.length ? `<div class="empty-state">No Customer Gateways found in the selected scope.</div>` : `
        <div class="vcn-group-card expanded" style="border-left:1px solid var(--border-color);box-shadow:var(--shadow);">
          <div class="table-wrap"><table>
            <thead><tr><th>Name</th><th>Customer Gateway ID</th><th>IP Address</th><th>BGP ASN</th><th>Type</th><th>Device Name</th><th>Region</th><th>State</th></tr></thead>
            <tbody>${cgws.map(c => `<tr><td><strong>${escapeHtml(c.display_name)}</strong></td><td><code>${escapeHtml(c.customer_gateway_id)}</code></td><td><code>${escapeHtml(c.ip_address || "-")}</code></td><td>${escapeHtml(c.bgp_asn || "-")}</td><td>${escapeHtml(c.type)}</td><td>${escapeHtml(c.device_name || "-")}</td><td>${escapeHtml(c.region)}</td><td>${awsStatePill(c.state)}</td></tr>`).join("")}</tbody>
          </table></div>
        </div>`;
    } else if (activeAwsCcVpnSub === "vgw") {
      tblHtml = !vgws.length ? `<div class="empty-state">No Virtual Private Gateways found in the selected scope.</div>` : `
        <div class="vcn-group-card expanded" style="border-left:1px solid var(--border-color);box-shadow:var(--shadow);">
          <div class="table-wrap"><table>
            <thead><tr><th>Name</th><th>Virtual Private Gateway ID</th><th>Attached VPCs</th><th>Amazon Side ASN</th><th>Type</th><th>Region</th><th>State</th></tr></thead>
            <tbody>${vgws.map(v => {
              const vpcsTxt = (v.vpc_attachments || []).map(a => `${escapeHtml(a.vpc_name || a.vpc_id)} (${escapeHtml(a.state)})`).join(", ") || "Detached";
              return `<tr><td><strong>${escapeHtml(v.display_name)}</strong></td><td><code>${escapeHtml(v.vpn_gateway_id)}</code></td><td>${vpcsTxt}</td><td>${escapeHtml(String(v.amazon_side_asn ?? "-"))}</td><td>${escapeHtml(v.type)}</td><td>${escapeHtml(v.region)}</td><td>${awsStatePill(v.state)}</td></tr>`;
            }).join("")}</tbody>
          </table></div>
        </div>`;
    } else if (activeAwsCcVpnSub === "conc") {
      tblHtml = !concs.length ? `<div class="empty-state">No Site-to-Site VPN Concentrators found in the selected scope.</div>` : `
        <div class="vcn-group-card expanded" style="border-left:1px solid var(--border-color);box-shadow:var(--shadow);">
          <div class="table-wrap"><table>
            <thead><tr><th>Name</th><th>VPN Concentrator ID</th><th>Type</th><th>Transit Gateway</th><th>Region</th><th>State</th></tr></thead>
            <tbody>${concs.map(c => `<tr><td><strong>${escapeHtml(c.display_name)}</strong></td><td><code>${escapeHtml(c.vpn_concentrator_id)}</code></td><td>${escapeHtml(c.type || "-")}</td><td><code>${escapeHtml(c.transit_gateway_id || "-")}</code></td><td>${escapeHtml(c.region)}</td><td>${awsStatePill(c.state)}</td></tr>`).join("")}</tbody>
          </table></div>
        </div>`;
    } else if (activeAwsCcVpnSub === "s2s") {
      tblHtml = !vpns.length ? `<div class="empty-state">No Site-to-Site VPN Connections found in the selected scope.</div>` : `
        <div class="vcn-group-list">
          ${vpns.map(v => {
            const isExp = awsCcExpandedVpnId === v.vpn_connection_id;
            const targetGw = v.transit_gateway_id ? `TGW: ${v.transit_gateway_id}` : (v.vpn_gateway_id ? `VGW: ${v.vpn_gateway_id}` : "-");
            const tPill = v.tunnels_up === v.tunnels_total && v.tunnels_total > 0 ? "status-enabled" : (v.tunnels_up > 0 ? "status-warning" : "status-error");
            return `
              <div class="vcn-group-card ${isExp ? "expanded" : ""}">
                <button type="button" class="vcn-group-header" onclick="awsCcExpandedVpnId=(awsCcExpandedVpnId==='${escapeAttr(v.vpn_connection_id)}'?'':'${escapeAttr(v.vpn_connection_id)}');renderPage(false);">
                  <div class="vcn-group-left">
                    ${chevronSvg()}
                    <span class="vcn-group-title" style="color:var(--text-primary);font-weight:400;">${escapeHtml(v.display_name)}</span>
                    <span class="field-hint">(${escapeHtml(v.vpn_connection_id)})</span>
                    <span class="color-pill pill-neutral">${v.static_routes_only ? "Static" : "BGP Dynamic"}</span>
                  </div>
                  <div class="vcn-group-right" style="flex-wrap:nowrap;">
                    <span class="color-pill pill-neutral">${escapeHtml(targetGw)}</span>
                    <span class="color-pill pill-neutral">${escapeHtml(v.customer_gateway_id || "-")}</span>
                    <span class="status-pill ${tPill}">${v.tunnels_up}/${v.tunnels_total} UP</span>
                    <span class="color-pill pill-subnet">${escapeHtml(v.region)}</span>
                    ${awsStatePill(v.state)}
                  </div>
                </button>
                ${isExp ? `
                  <div class="vcn-group-body">
                    <div class="line-section inst-card-net" style="margin-bottom:10px;">
                      <div class="line-section-head"><span style="color:var(--vcn-accent);">IPsec Tunnel Telemetry (${(v.tunnels || []).length})</span></div>
                      <div class="table-wrap"><table>
                        <thead><tr><th>Tunnel #</th><th>Outside IP</th><th>Status</th><th>Accepted Routes</th><th>Status Message</th><th>Last Status Change</th></tr></thead>
                        <tbody>${(v.tunnels || []).map(t => `<tr><td>Tunnel ${t.tunnel_index}</td><td><code>${escapeHtml(t.outside_ip)}</code></td><td>${awsStatePill(t.status)}</td><td>${t.accepted_route_count}</td><td>${escapeHtml(t.status_message || "-")}</td><td>${t.last_status_change ? escapeHtml(formatUtc(t.last_status_change)) : "-"}</td></tr>`).join("") || `<tr><td colspan="6">No tunnel telemetry</td></tr>`}</tbody>
                      </table></div>
                    </div>
                    <div class="line-section inst-card-place">
                      <div class="line-section-head"><span style="color:var(--rt-accent);">Static / Propagated Routes (${(v.routes || []).length})</span></div>
                      <div class="table-wrap"><table>
                        <thead><tr><th>Destination CIDR</th><th>Source</th><th>State</th></tr></thead>
                        <tbody>${(v.routes || []).map(r => `<tr><td><code>${escapeHtml(r.destination_cidr)}</code></td><td>${escapeHtml(r.source)}</td><td>${awsStatePill(r.state)}</td></tr>`).join("") || `<tr><td colspan="3">No static routes (BGP dynamic)</td></tr>`}</tbody>
                      </table></div>
                    </div>
                  </div>
                ` : ""}
              </div>
            `;
          }).join("")}
        </div>`;
    } else if (activeAwsCcVpnSub === "client") {
      tblHtml = !cvpns.length ? `<div class="empty-state">No Client VPN Endpoints found in the selected scope.</div>` : `
        <div class="vcn-group-card expanded" style="border-left:1px solid var(--border-color);box-shadow:var(--shadow);">
          <div class="table-wrap"><table>
            <thead><tr><th>Name</th><th>Client VPN Endpoint ID</th><th>Client CIDR</th><th>VPC</th><th>Protocol / Port</th><th>Auth</th><th>Target Networks</th><th>Region</th><th>State</th></tr></thead>
            <tbody>${cvpns.map(cv => `<tr><td><strong>${escapeHtml(cv.display_name)}</strong></td><td><code>${escapeHtml(cv.client_vpn_endpoint_id)}</code></td><td><code>${escapeHtml(cv.client_cidr_block)}</code></td><td>${escapeHtml(cv.vpc_name || cv.vpc_id || "-")}</td><td>${escapeHtml(cv.transport_protocol)} / ${escapeHtml(String(cv.vpn_port ?? "-"))}</td><td>${escapeHtml((cv.authentication_types || []).join(", ") || "-")}</td><td>${(cv.associated_target_networks || []).length}</td><td>${escapeHtml(cv.region)}</td><td>${awsStatePill(cv.state)}</td></tr>`).join("")}</tbody>
          </table></div>
        </div>`;
    }

    subContentHtml = `
      <div class="inner-tabs" style="margin-bottom:4px;">
        ${subTabBtn("cgw", "Customer gateways", cgws.length)}
        ${subTabBtn("vgw", "Virtual private gateways", vgws.length)}
        ${subTabBtn("conc", "Site-to-Site VPN Concentrators", concs.length)}
        ${subTabBtn("s2s", "Site-to-Site VPN connections", vpns.length)}
        ${subTabBtn("client", "Client VPN endpoints", cvpns.length)}
      </div>
      ${tblHtml}
    `;
  } else {
    const subTabBtn = (id, lbl, cnt) => `<button type="button" class="inner-tab ${activeAwsCcTgwSub === id ? "active" : ""}" onclick="activeAwsCcTgwSub='${id}';sessionStorage.setItem('nmon_aws_cc_tgw_sub','${id}');renderPage(false);">${lbl} <span class="tab-count">${cnt}</span></button>`;
    let tblHtml = "";

    if (activeAwsCcTgwSub === "tgw") {
      tblHtml = !tgws.length ? `<div class="empty-state">No Transit Gateways found in the selected scope.</div>` : `
        <div class="vcn-group-card expanded" style="border-left:1px solid var(--border-color);box-shadow:var(--shadow);">
          <div class="table-wrap"><table>
            <thead><tr><th>Name</th><th>Transit Gateway ID</th><th>Amazon Side ASN</th><th>DNS / ECMP / Multicast</th><th>Default RT Assoc / Prop</th><th>Region</th><th>State</th></tr></thead>
            <tbody>${tgws.map(t => `<tr><td><strong>${escapeHtml(t.display_name)}</strong></td><td><code>${escapeHtml(t.transit_gateway_id)}</code></td><td>${escapeHtml(String(t.amazon_side_asn ?? "-"))}</td><td>DNS: ${escapeHtml(t.dns_support)} · ECMP: ${escapeHtml(t.vpn_ecmp_support)} · MC: ${escapeHtml(t.multicast_support)}</td><td>Assoc: ${escapeHtml(t.default_route_table_association)} · Prop: ${escapeHtml(t.default_route_table_propagation)}</td><td>${escapeHtml(t.region)}</td><td>${awsStatePill(t.state)}</td></tr>`).join("")}</tbody>
          </table></div>
        </div>`;
    } else if (activeAwsCcTgwSub === "att") {
      tblHtml = !atts.length ? `<div class="empty-state">No Transit Gateway Attachments found in the selected scope.</div>` : `
        <div class="vcn-group-card expanded" style="border-left:1px solid var(--border-color);box-shadow:var(--shadow);">
          <div class="table-wrap"><table>
            <thead><tr><th>Name</th><th>Attachment ID</th><th>Transit Gateway</th><th>Resource Type</th><th>Resource ID / Name</th><th>Associated Route Table</th><th>Region</th><th>State</th></tr></thead>
            <tbody>${atts.map(a => `<tr><td><strong>${escapeHtml(a.display_name)}</strong></td><td><code>${escapeHtml(a.transit_gateway_attachment_id)}</code></td><td>${escapeHtml(a.transit_gateway_name)}</td><td><span class="color-pill pill-vcn">${escapeHtml(a.resource_type)}</span></td><td>${escapeHtml(a.resource_name || a.resource_id)}</td><td><code>${escapeHtml(a.associated_rt_id || "-")}</code></td><td>${escapeHtml(a.region)}</td><td>${awsStatePill(a.state)}</td></tr>`).join("")}</tbody>
          </table></div>
        </div>`;
    } else if (activeAwsCcTgwSub === "pt") {
      tblHtml = !pts.length ? `<div class="empty-state">No Transit Gateway Policy Tables found in the selected scope.</div>` : `
        <div class="vcn-group-card expanded" style="border-left:1px solid var(--border-color);box-shadow:var(--shadow);">
          <div class="table-wrap"><table>
            <thead><tr><th>Name</th><th>Policy Table ID</th><th>Transit Gateway</th><th>Created Time</th><th>Region</th><th>State</th></tr></thead>
            <tbody>${pts.map(p => `<tr><td><strong>${escapeHtml(p.display_name)}</strong></td><td><code>${escapeHtml(p.policy_table_id)}</code></td><td>${escapeHtml(p.transit_gateway_name)}</td><td>${p.creation_time ? escapeHtml(formatUtc(p.creation_time)) : "-"}</td><td>${escapeHtml(p.region)}</td><td>${awsStatePill(p.state)}</td></tr>`).join("")}</tbody>
          </table></div>
        </div>`;
    } else if (activeAwsCcTgwSub === "rt") {
      tblHtml = !rts.length ? `<div class="empty-state">No Transit Gateway Route Tables found in the selected scope.</div>` : `
        <div class="vcn-group-list">
          ${rts.map(r => {
            const isExp = awsCcExpandedRtId === r.route_table_id;
            return `
              <div class="vcn-group-card inst-flat-card ${isExp ? "expanded" : ""}">
                <button type="button" class="vcn-group-header" onclick="awsCcExpandedRtId=(awsCcExpandedRtId==='${escapeAttr(r.route_table_id)}'?'':'${escapeAttr(r.route_table_id)}');renderPage(false);">
                  <div class="vcn-group-left">
                    ${chevronSvg()}
                    <span class="vcn-group-title" style="color:var(--text-primary);font-weight:400;">${escapeHtml(r.display_name)}</span>
                    <span class="field-hint">(${escapeHtml(r.route_table_id)})</span>
                    <span class="color-pill pill-neutral">${escapeHtml(r.transit_gateway_name)}</span>
                  </div>
                  <div class="vcn-group-right">
                    <span class="color-pill pill-neutral">Assoc: ${r.default_association ? "Yes" : "No"} · Prop: ${r.default_propagation ? "Yes" : "No"}</span>
                    <span class="color-pill pill-vcn">${r.routes_count || 0} Route(s)</span>
                    <span class="color-pill pill-subnet">${escapeHtml(r.region)}</span>
                    ${awsStatePill(r.state)}
                  </div>
                </button>
                ${isExp ? `
                  <div class="vcn-group-body">
                    <div class="table-wrap"><table>
                      <thead><tr><th>Destination CIDR</th><th>Type</th><th>Attachment / Target</th><th>State</th></tr></thead>
                      <tbody>${(r.routes || []).map(rr => {
                        const tgt = (rr.attachments || []).map(a => `${a.resource_type}: ${a.resource_id} (${a.attachment_id})`).join(", ") || "-";
                        return `<tr><td><code>${escapeHtml(rr.destination_cidr)}</code></td><td>${escapeHtml(rr.type)}</td><td><code>${escapeHtml(tgt)}</code></td><td>${awsStatePill(rr.state)}</td></tr>`;
                      }).join("") || `<tr><td colspan="4">No active or blackhole routes</td></tr>`}</tbody>
                    </table></div>
                  </div>
                ` : ""}
              </div>
            `;
          }).join("")}
        </div>`;
    } else if (activeAwsCcTgwSub === "mc") {
      tblHtml = !mcs.length ? `<div class="empty-state">No Transit Gateway Multicast Domains found in the selected scope.</div>` : `
        <div class="vcn-group-card expanded" style="border-left:1px solid var(--border-color);box-shadow:var(--shadow);">
          <div class="table-wrap"><table>
            <thead><tr><th>Name</th><th>Multicast Domain ID</th><th>Transit Gateway</th><th>IGMPv2 / Static Sources</th><th>Auto Accept Shared</th><th>Region</th><th>State</th></tr></thead>
            <tbody>${mcs.map(m => `<tr><td><strong>${escapeHtml(m.display_name)}</strong></td><td><code>${escapeHtml(m.multicast_domain_id)}</code></td><td>${escapeHtml(m.transit_gateway_name)}</td><td>IGMPv2: ${escapeHtml(m.igmpv2_support)} · Static: ${escapeHtml(m.static_sources_support)}</td><td>${escapeHtml(m.auto_accept_shared_associations)}</td><td>${escapeHtml(m.region)}</td><td>${awsStatePill(m.state)}</td></tr>`).join("")}</tbody>
          </table></div>
        </div>`;
    } else if (activeAwsCcTgwSub === "mp") {
      tblHtml = !mps.length ? `<div class="empty-state">No Transit Gateway Metering Policies found in the selected scope.</div>` : `
        <div class="vcn-group-card expanded" style="border-left:1px solid var(--border-color);box-shadow:var(--shadow);">
          <div class="table-wrap"><table>
            <thead><tr><th>Name</th><th>Metering Policy ID</th><th>Transit Gateway</th><th>Middlebox Attachments</th><th>Effective At</th><th>Region</th><th>State</th></tr></thead>
            <tbody>${mps.map(m => `<tr><td><strong>${escapeHtml(m.display_name)}</strong></td><td><code>${escapeHtml(m.metering_policy_id)}</code></td><td>${escapeHtml(m.transit_gateway_name)}</td><td>${escapeHtml((m.middlebox_attachment_ids || []).join(", ") || "-")}</td><td>${m.update_effective_at ? escapeHtml(formatUtc(m.update_effective_at)) : "-"}</td><td>${escapeHtml(m.region)}</td><td>${awsStatePill(m.state)}</td></tr>`).join("")}</tbody>
          </table></div>
        </div>`;
    }

    subContentHtml = `
      <div class="inner-tabs" style="margin-bottom:4px;">
        ${subTabBtn("tgw", "Transit gateways", tgws.length)}
        ${subTabBtn("att", "Transit gateway attachments", atts.length)}
        ${subTabBtn("pt", "Transit gateway policy tables", pts.length)}
        ${subTabBtn("rt", "Transit gateway route tables", rts.length)}
        ${subTabBtn("mc", "Transit gateway multicast", mcs.length)}
        ${subTabBtn("mp", "Metering policies", mps.length)}
      </div>
      ${tblHtml}
    `;
  }

  container.innerHTML = `
    <div class="${stageClass}" style="display:flex;flex-direction:column;gap:12px;">
      <div class="sync-bar">
        <div class="sync-meta">
          <span class="sync-chip"><span class="dot-indicator" style="background:${si.last_error ? "#d97706" : "#10b981"};"></span>Last Sync: ${si.last_sync_at ? escapeHtml(formatUtc(si.last_sync_at)) : "Never"}</span>
        </div>
        <div class="sync-controls">
          <button type="button" class="btn-primary" onclick="syncAwsCcNow()" ${awsCcIsSyncing ? "disabled" : ""}>${awsCcIsSyncing ? "Syncing..." : "Sync Connectivity"}</button>
        </div>
      </div>

      ${awsApiError ? `<div class="alert-error">${escapeHtml(awsApiError)}</div>` : ""}
      ${si.last_error ? `<div class="alert-error">${escapeHtml(si.last_error)}</div>` : ""}

      <div class="fw-kpi-grid" style="grid-template-columns:repeat(auto-fit,minmax(170px,1fr));">
        ${(() => {
          const tunUp = vpns.reduce((a, v) => a + (Number(v.tunnels_up) || 0), 0);
          const tunTot = vpns.reduce((a, v) => a + (Number(v.tunnels_total) || 0), 0);
          const tunCls = tunTot === 0 ? "pill-neutral" : (tunUp === tunTot ? "status-enabled" : (tunUp > 0 ? "status-warning" : "status-error"));
          return `
            <div class="fw-kpi-card"><div><div class="lb-kpi-label">Site-to-Site VPNs</div><div class="lb-kpi-value">${vpns.length}</div></div><span class="status-pill ${tunCls}">${tunUp}/${tunTot} Tunnels UP</span></div>
            <div class="fw-kpi-card"><div><div class="lb-kpi-label">CGWs &amp; VGWs</div><div class="lb-kpi-value">${cgws.length + vgws.length}</div></div><span class="color-pill pill-subnet">VPN Gateways</span></div>
            <div class="fw-kpi-card"><div><div class="lb-kpi-label">Client VPN</div><div class="lb-kpi-value">${cvpns.length}</div></div><span class="color-pill pill-rt">Endpoints</span></div>
            <div class="fw-kpi-card"><div><div class="lb-kpi-label">Transit Gateways</div><div class="lb-kpi-value">${tgws.length}</div></div><span class="color-pill pill-nsg">${atts.length} Attachments</span></div>
            <div class="fw-kpi-card"><div><div class="lb-kpi-label">TGW Route Tables</div><div class="lb-kpi-value">${rts.length}</div></div><span class="color-pill pill-neutral">Routing</span></div>
          `;
        })()}
      </div>

      <div class="net-tabs">
        <button type="button" class="net-tab ${activeAwsCcMainTab === "vpn" ? "active" : ""}" onclick="activeAwsCcMainTab='vpn';sessionStorage.setItem('nmon_aws_cc_main','vpn');renderPage(false);"><span>Virtual Private Network</span><span class="tab-count">${vpnTotal}</span></button>
        <button type="button" class="net-tab ${activeAwsCcMainTab === "tgw" ? "active" : ""}" onclick="activeAwsCcMainTab='tgw';sessionStorage.setItem('nmon_aws_cc_main','tgw');renderPage(false);"><span>Transit gateway's</span><span class="tab-count">${tgwTotal}</span></button>
      </div>

      <div class="filter-bar" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
        ${buildAwsCcDropdown("awsCcAcct", "account", awsCcAccountFilter, acctOptions, "#ff9900")}
        ${buildAwsCcDropdown("awsCcReg", "region", awsCcRegionFilter, regOptions, "#0ea5e9")}
        <input type="text" class="filter-input" style="min-width:260px;" placeholder="Search CGW, VGW, VPN, TGW, Attachment, CIDR..." value="${escapeAttr(awsCcSearchFilter)}" oninput="awsCcSearchFilter=this.value;renderPage(false);" />
      </div>

      ${subContentHtml}
    </div>
  `;
}
