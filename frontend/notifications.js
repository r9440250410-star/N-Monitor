/* ============================================================================
 * Notifications Module (frontend/notifications.js)
 * Gmail Active · Outlook Coming Soon.
 * Per-recipient-email notification rules with wide expandable granular UI.
 * Zero mock data.
 * ============================================================================ */

let notifConfig = {
  provider: "gmail",
  smtp_server: "smtp.gmail.com",
  smtp_port: 587,
  security_mode: "STARTTLS",
  email: "",
  password: "",
  has_password: false,
  sender_name: "N-Monitor Alerts",
  authenticated: false,
  authenticated_at: "",
  subscriptions: []
};
let notifLogs = [];
let notifDynamicCatalog = {
  oci: { accounts: [], resources: [] },
  aws: { accounts: [], resources: [] },
  snmp: { accounts: [], resources: [] },
  firewalls: { accounts: [], resources: [] },
  item_counts: {},
  group_counts: {}
};
let notifCatalogLoaded = false;
let notifLogsRefreshing = false;
let notifSenderValidated = false;
let notifSubBusy = false;
let notifErr = "";
let notifOk = "";
let notifExpandedLogRows = new Set();

function toggleNotifAuditRow(idx) {
  const key = String(idx);
  if (notifExpandedLogRows.has(key)) notifExpandedLogRows.delete(key);
  else notifExpandedLogRows.add(key);
  if (typeof renderPage === "function") renderPage(false);
}

function expandAllNotifAuditRows() {
  notifExpandedLogRows = new Set((notifLogs || []).map((_, i) => String(i)));
  if (typeof renderPage === "function") renderPage(false);
}

function collapseAllNotifAuditRows() {
  notifExpandedLogRows.clear();
  if (typeof renderPage === "function") renderPage(false);
}

const NOTIF_CLOUD_CATALOG = [
  {
    cloudKey: "oci_enabled",
    title: "Oracle Cloud (OCI)",
    accent: "#C74634",
    cardClass: "inst-card-net",
    groups: [
      {
        key: "oci_networking",
        label: "VCN & Networking",
        pill: "pill-vcn",
        items: [
          { key: "oci_vcn", label: "VCN (Virtual Cloud Network)", desc: "Grouped alert on Create/Delete (auto-bundles Default Route Table, Security List, DHCP Options & DNS Resolver) + CIDR/DNS updates" },
          { key: "oci_subnet", label: "Subnets", desc: "Created, Modified, CIDR/Public-Private/Route Table changed, or Deleted" },
          { key: "oci_route_table", label: "Route Tables & Rules", desc: "Route table or route destination/target added, modified, or removed" },
          { key: "oci_security_list", label: "Security Lists", desc: "Ingress/Egress rules added, modified, or removed" },
          { key: "oci_nsg", label: "Network Security Groups (NSG)", desc: "NSG rules or attached VNICs added, modified, or removed" },
          { key: "oci_gateway", label: "Gateways", desc: "IGW, NAT, Service Gateway, DRG, Local Peering changes" },
          { key: "oci_psa", label: "Private Service Access (PSA)", desc: "PSA endpoint created, Private IP/FQDN/NSG/ZPR changed, or deleted" }
        ]
      },
      {
        key: "oci_compute",
        label: "Compute & Performance",
        pill: "pill-rt",
        items: [
          { key: "oci_instance_changes", label: "Compute Instances", desc: "Grouped provisioning alert (Instance + Primary VNIC, Private/Public IP, Boot/Block Volumes, Metadata & Agent) + Shape/State updates" },
          { key: "oci_instance_cpu", label: "Instance High CPU", desc: "OCI Monitoring CPU Utilization >= CPU Threshold %" },
          { key: "oci_instance_mem", label: "Instance High Memory", desc: "OCI Monitoring Memory Utilization >= Memory Threshold %" },
          { key: "oci_dedicated_host", label: "Dedicated VM Hosts", desc: "Dedicated host created, modified, or deleted" },
          { key: "oci_instance_pool", label: "Instance Pools & Autoscaling", desc: "Pool size, config, or autoscaling policy changes" },
          { key: "oci_custom_image", label: "Custom Images", desc: "Custom image created, modified, or deleted" },
          { key: "oci_reserved_public_ip", label: "Reserved Public IPv4 Addresses", desc: "Reserved public IP created, assigned/unassigned, or released" }
        ]
      },
      {
        key: "oci_storage",
        label: "Storage Services",
        pill: "pill-sec",
        items: [
          { key: "oci_block_volume", label: "Block Volumes, Backups & Replicas", desc: "Block volume size, attachment, backup, or replica changes" },
          { key: "oci_boot_volume", label: "Boot Volumes, Backups & Replicas", desc: "Boot volume, backup, or cross-region replica changes" },
          { key: "oci_volume_group", label: "Volume Groups & Backup Policies", desc: "Volume group membership or backup policy changes" },
          { key: "oci_file_storage", label: "File Systems & Mount Targets", desc: "FSS file system, mount target, or snapshot policy changes" },
          { key: "oci_object_storage", label: "Object Storage & Private Endpoints", desc: "Bucket created/deleted, Objects added/removed/size changed, Public access, Versioning, Lifecycle/Retention rules, or Private Endpoint changed" }
        ]
      },
      {
        key: "oci_databases",
        label: "Databases (OCI)",
        pill: "pill-nsg",
        items: [
          { key: "oci_db_instances", label: "OCI Databases (Autonomous, Base, MySQL, PostgreSQL, Exadata, NoSQL)", desc: "Lifecycle state drop, High CPU/Memory/Storage >= Threshold, HA/Data Guard, Storage GB, Shape, Version, or Endpoint/Port changed" },
          { key: "oci_db_backups", label: "Database Backups", desc: "Automated or manual database backup completed, failed, or deleted" }
        ]
      },
      {
        key: "oci_services",
        label: "Oracle Service's",
        pill: "pill-vcn",
        items: [
          { key: "oci_oke", label: "Kubernetes Clusters (OKE) & Node Pools", desc: "Cluster state/K8s version changed, Node pool size changed, or Worker node Ready count dropped" },
          { key: "oci_functions", label: "Functions Applications", desc: "Function app created/deleted, Functions count, Subnets, or NSGs changed" },
          { key: "oci_container_instances", label: "Container Instances", desc: "Container instance stopped/failed, Containers count, Shape, or Private IP changed" },
          { key: "oci_ocir", label: "Container Registry (OCIR)", desc: "Images pushed/deleted, Public visibility toggled, or Immutability changed" },
          { key: "oci_artifact_registry", label: "Artifact Registry", desc: "Artifacts published/deleted, Versions changed, or Immutability changed" },
          { key: "oci_streaming", label: "Streaming (Streams, Pools, Kafka Connect & Connectors)", desc: "Stream Put/Get failures, Partitions/Retention changed, Private endpoint IP, or Kafka Connect/Connector failed" },
          { key: "oci_queue", label: "Queue Service", desc: "Dead-Letter Queue (DLQ) messages spike, Channels/Consumer Groups changed, or Visibility/Retention changed" }
        ]
      },
      {
        key: "oci_security",
        label: "Security & Identity",
        pill: "pill-gw",
        items: [
          { key: "oci_network_firewall", label: "OCI Network Firewalls", desc: "Firewall state, Attached Security Policy, Rule count, Subnet, or IPv4 changed" },
          { key: "oci_waf", label: "WAF Firewalls", desc: "WAF state, Attached Policy, or Protected Load Balancers count changed" },
          { key: "oci_identity_domain", label: "Identity Domains", desc: "Users, Groups, Admin Role assignments, Dynamic Groups, or Integrated Apps count changed" },
          { key: "oci_network_source", label: "Network Sources", desc: "Allowed Public CIDRs or VCN Sources added, modified, or removed" },
          { key: "oci_iam_policy", label: "IAM Policies", desc: "IAM Policy statements added, modified, or removed (Before → After diff)" },
          { key: "oci_compartment", label: "Compartments", desc: "Compartment created, renamed, parent changed, policy count changed, or deleted" }
        ]
      },
      {
        key: "oci_lb",
        label: "Load Balancing",
        pill: "pill-subnet",
        items: [
          { key: "oci_alb", label: "Application Load Balancers (ALB)", desc: "ALB created, listener/backend/IPs/shape changed, or deleted" },
          { key: "oci_nlb", label: "Network Load Balancers (NLB)", desc: "NLB created, listener/backend/IPs changed, or deleted" }
        ]
      },
      {
        key: "oci_connectivity",
        label: "Customer Connectivity & VPN",
        pill: "pill-nsg",
        items: [
          { key: "oci_ipsec", label: "IPsec VPN Connections & Tunnels", desc: "IPsec connection created/deleted or Tunnel status UP/DOWN change" },
          { key: "oci_fastconnect", label: "FastConnect (Virtual Circuits & Cross-Connects)", desc: "Virtual circuit state, BGP session DOWN/UP, Bandwidth, or BGP IP changed" },
          { key: "oci_cpe", label: "CPE Devices", desc: "Customer-Premises Equipment added, IP/Vendor shape modified, or removed" },
          { key: "oci_drg", label: "Dynamic Routing Gateways (DRG)", desc: "DRG created, attachments/route tables/distributions changed, or deleted" }
        ]
      }
    ]
  },
  {
    cloudKey: "aws_enabled",
    title: "Amazon Web Services (AWS)",
    accent: "#d97706",
    cardClass: "inst-card-place",
    groups: [
      {
        key: "aws_vpc",
        label: "VPC & Networking",
        pill: "pill-vcn",
        items: [
          { key: "aws_vpc_core", label: "Amazon VPC", desc: "VPC Created, Modified, CIDR changed, or Deleted" },
          { key: "aws_subnet", label: "VPC Subnets", desc: "Subnet Created, Modified, CIDR/Public-Private/RT changed, or Deleted" },
          { key: "aws_route_table", label: "Route Tables & Routes", desc: "Route table or route destination/target added, blackholed, or removed" },
          { key: "aws_security_group", label: "Security Groups", desc: "Inbound & Outbound Security Group rules added, modified, or removed" },
          { key: "aws_network_acl", label: "Network ACLs (NACLs)", desc: "Stateless NACL Inbound/Outbound allow/deny entries changed" },
          { key: "aws_gateway", label: "Gateways & VPC Peering", desc: "IGW, NAT Gateway, Egress-Only IGW, VGW, Transit Gateway, VPC Peering" },
          { key: "aws_endpoint", label: "VPC Endpoints (PrivateLink)", desc: "Gateway or Interface VPC Endpoints created, modified, or deleted" }
        ]
      },
      {
        key: "aws_compute",
        label: "EC2 Compute & CloudWatch",
        pill: "pill-rt",
        items: [
          { key: "aws_ec2_changes", label: "EC2 Instances, RIs, EIPs & ENIs", desc: "Instance launched/state/IP/type changed, Reserved Instances, Elastic IPs, or Network Interfaces changed" },
          { key: "aws_ec2_cpu", label: "EC2 High CPU (CloudWatch)", desc: "AWS/EC2 CPUUtilization >= CPU Threshold %" },
          { key: "aws_launch_template", label: "Launch Configurations", desc: "Launch configuration or launch template created, versioned, or deleted" },
          { key: "aws_asg", label: "Auto Scaling Groups (ASG)", desc: "ASG min/desired/max capacity or lifecycle changes" },
          { key: "aws_dedicated_host", label: "Dedicated Hosts", desc: "EC2 Dedicated Host allocated, modified, or released" },
          { key: "aws_capacity_reservation", label: "Capacity Reservations & Placement", desc: "Capacity reservation or placement group changes" },
          { key: "aws_ami", label: "Owned AMIs", desc: "AMI created, modified, or deregistered" }
        ]
      },
      {
        key: "aws_storage",
        label: "EBS Storage & Lifecycle Manager",
        pill: "pill-subnet",
        items: [
          { key: "aws_ebs_volume", label: "EBS Volumes", desc: "EBS Volume created, resized, attached/detached, state changed, or deleted" },
          { key: "aws_ebs_snapshot", label: "EBS Snapshots", desc: "EBS Snapshot created, state changed, or deleted" },
          { key: "aws_dlm_policy", label: "DLM Lifecycle Policies", desc: "Data Lifecycle Manager policy created, modified, enabled/disabled, or deleted" }
        ]
      },
      {
        key: "aws_lb",
        label: "Load Balancing (ELBv2)",
        pill: "pill-vcn",
        items: [
          { key: "aws_elbv2_lb", label: "Load Balancers (ALB / NLB / GWLB)", desc: "Load Balancer created, state/DNS changed, listeners updated, or deleted" },
          { key: "aws_elbv2_tg", label: "Target Groups & Health", desc: "Target Group created, targets changed, or deleted" },
          { key: "aws_elbv2_ts", label: "Trust Stores (mTLS)", desc: "ELBv2 Trust Store created, CA/revocations changed, or deleted" }
        ]
      },
      {
        key: "aws_db",
        label: "RDS & Aurora Databases",
        pill: "pill-nsg",
        items: [
          { key: "aws_rds_cluster", label: "Aurora DB Clusters", desc: "Aurora Cluster created, status/role/failover changed, or deleted" },
          { key: "aws_rds_instance", label: "RDS & Aurora DB Instances", desc: "DB Instance created, role (Writer/Reader) changed, class/Multi-AZ updated, or deleted" },
          { key: "aws_rds_snapshot", label: "RDS & Aurora Snapshots", desc: "DB Cluster or Instance Snapshot created, completed, or deleted" }
        ]
      },
      {
        key: "aws_connectivity",
        label: "Customer Connectivity (VPN & TGW)",
        pill: "pill-gw",
        items: [
          { key: "aws_vpn_s2s", label: "Site-to-Site & Client VPN", desc: "CGW, VGW, VPN Concentrator, Site-to-Site VPN tunnel UP/DOWN, or Client VPN changes" },
          { key: "aws_tgw", label: "Transit Gateways & Routes", desc: "Transit Gateway, Attachments, Policy/Route Tables, Multicast, or Metering Policy changes" }
        ]
      }
    ]
  },
  {
    cloudKey: "snmp_enabled",
    title: "SNMP / Host & Monitoring",
    accent: "#0f766e",
    cardClass: "inst-card-vol",
    groups: [
      {
        key: "snmp_host_removed_down",
        label: "Host Status & Tool Removals",
        pill: "pill-sec",
        items: [
          { key: "snmp_host_down", label: "Host Down / Unreachable", desc: "SNMP agent unreachable, timeout, or host DOWN" },
          { key: "snmp_host_reboot", label: "Host Reboot / Restarted", desc: "Host uptime reset or unexpected reboot detected" },
          { key: "snmp_host_removed", label: "Instance / Host Removed from Tool", desc: "Host deleted or removed from N-Monitor SNMP targets" }
        ]
      },
      {
        key: "snmp_services_ports",
        label: "Services & Ports (SMTP / Daemons)",
        pill: "pill-gw",
        items: [
          { key: "snmp_service_stopped", label: "Monitored Service Stopped / Restarted", desc: "Linux daemon/service stopped or restarted" },
          { key: "snmp_port_hung", label: "Port / Socket Hung or Down", desc: "SMTP / TCP / UDP port unreachable or hung socket threshold breached" }
        ]
      },
      {
        key: "snmp_cpu_memory",
        label: "CPU / Memory / Sessions",
        pill: "pill-subnet",
        items: [
          { key: "snmp_high_cpu", label: "High CPU Utilization", desc: "SNMP Host CPU % >= Threshold" },
          { key: "snmp_high_mem", label: "High Memory Utilization", desc: "SNMP Host Memory % >= Threshold" },
          { key: "snmp_high_session", label: "High Active Sessions", desc: "Established TCP sessions exceeded threshold" }
        ]
      }
    ]
  },
  {
    cloudKey: "fw_enabled",
    title: "Firewalls & Threat Security",
    accent: "#be123f",
    cardClass: "inst-card-sec",
    groups: [
      {
        key: "fw_threats_security",
        label: "Threat Intel & Security Flags",
        pill: "pill-sec",
        items: [
          { key: "fw_threat_hit", label: "Threat Intel Intercepts (THREAT_HIT)", desc: "Blocked / malicious public IP & FQDN matches from traffic logs & syslog" },
          { key: "fw_security_flag", label: "Admin Security Audit Flags (SECURITY_FLAG)", desc: "Untrusted admin IP, unauthorized login user, or intrusion attempts" }
        ]
      },
      {
        key: "fw_lifecycle",
        label: "Firewall Onboarding & Changes",
        pill: "pill-vcn",
        items: [
          { key: "fw_onboarding_changes", label: "Onboarded, Modified & Removed Firewalls", desc: "Alert immediately when a FortiGate, Palo Alto, or Check Point firewall is added, updated, or deleted" }
        ]
      },
      {
        key: "fw_health",
        label: "Appliance Health, Interfaces & HA",
        pill: "pill-gw",
        items: [
          { key: "fw_down", label: "Firewall Unreachable / Recovery", desc: "Appliance API unreachable, timeout, or connection loss" },
          { key: "fw_interface_down", label: "Interface Link Loss & Admin Down", desc: "Operational carrier drop or administratively disabled port" },
          { key: "fw_high_resources", label: "High CPU / Memory & HA Split-Brain", desc: "Critical CPU/RAM load or HA cluster split-brain flag" }
        ]
      }
    ]
  }
];

const NOTIF_DEFAULT_RULES = (() => {
  const out = { cpu_threshold_pct: 85, memory_threshold_pct: 85, cooldown_minutes: 15 };
  NOTIF_CLOUD_CATALOG.forEach(c => {
    out[c.cloudKey] = true;
    c.groups.forEach(g => {
      out[g.key] = true;
      g.items.forEach(it => { out[it.key] = true; });
    });
  });
  return out;
})();

let notifSubDraftRules = { ...NOTIF_DEFAULT_RULES };
let notifSubDraftScope = {
  oci: { accounts: [], resources: [] },
  aws: { accounts: [], resources: [] },
  snmp: { accounts: [], resources: [] },
  firewalls: { accounts: [], resources: [] }
};
let notifSubDraftRuleName = "";
let notifModalResSearch = { oci: "", aws: "", snmp: "", firewalls: "" };
let notifExpandedGroups = new Set();

function _emptyNotifScope() {
  return {
    oci: { accounts: [], resources: [] },
    aws: { accounts: [], resources: [] },
    snmp: { accounts: [], resources: [] },
    firewalls: { accounts: [], resources: [] }
  };
}

function _cloneNotifScope(raw) {
  const out = _emptyNotifScope();
  if (!raw || typeof raw !== "object") return out;
  ["oci", "aws", "snmp", "firewalls"].forEach(slot => {
    const s = raw[slot];
    if (s && typeof s === "object") {
      out[slot] = {
        accounts: Array.isArray(s.accounts) ? [...s.accounts] : [],
        resources: Array.isArray(s.resources) ? [...s.resources] : []
      };
    }
  });
  return out;
}

async function fetchNotificationsCatalog(reRenderModal = false) {
  try {
    const res = await fetch(`${API_BASE}/notifications/catalog`);
    if (res.ok) {
      const data = await res.json();
      if (data && typeof data === "object") {
        notifDynamicCatalog = {
          oci: data.oci || { accounts: [], resources: [] },
          aws: data.aws || { accounts: [], resources: [] },
          snmp: data.snmp || { accounts: [], resources: [] },
          firewalls: data.firewalls || { accounts: [], resources: [] },
          item_counts: data.item_counts || {},
          group_counts: data.group_counts || {}
        };
        notifCatalogLoaded = true;
      }
    }
  } catch (err) {}
  if (reRenderModal && document.getElementById("notifSubModal")?.classList.contains("open")) {
    renderNotifSubModalBody();
  }
}

async function fetchNotificationsConfig(reRender = false) {
  try {
    const res = await fetch(`${API_BASE}/notifications/config`);
    if (res.ok) {
      const data = await res.json();
      if (data.config) notifConfig = data.config;
      notifLogs = Array.isArray(data.logs) ? data.logs : [];
    }
  } catch (err) {
    // Handled cleanly in UI banner
  }
  if (reRender && currentPage === "Settings" && activeSettingsTab === "notifications") {
    renderPage(false);
  }
}

async function refreshNotifAuditLog() {
  if (notifLogsRefreshing) return;
  notifLogsRefreshing = true;
  const btn = document.getElementById("notifAuditRefreshBtn");
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = `<span class="snmp-spin">↻</span> Refreshing...`;
  }
  try {
    await fetchNotificationsConfig(false);
  } finally {
    notifLogsRefreshing = false;
    if (currentPage === "Settings" && activeSettingsTab === "notifications") {
      renderPage(false);
      const wrapAfter = document.getElementById("notifAuditLogWrap");
      if (wrapAfter) {
        wrapAfter.classList.remove("notif-audit-flicker");
        void wrapAfter.offsetWidth;
        wrapAfter.classList.add("notif-audit-flicker");
      }
    }
  }
}

async function clearNotifAuditLog() {
  notifErr = "";
  notifOk = "";
  try {
    const res = await fetch(`${API_BASE}/notifications/logs`, { method: "DELETE" });
    if (res.ok) {
      notifLogs = [];
      notifOk = "Notification Delivery Audit Log history cleared.";
    } else {
      notifErr = "Failed to clear notification delivery log.";
    }
  } catch (err) {
    notifErr = "Network error while clearing notification delivery log.";
  }
  if (currentPage === "Settings" && activeSettingsTab === "notifications") {
    renderPage(false);
  }
}

// ==================== GMAIL SENDER AUTH MODAL ====================

function openNotifSenderModal() {
  notifSenderValidated = false;
  const errEl = document.getElementById("notifSenderErr");
  const okEl = document.getElementById("notifSenderOk");
  const saveBtn = document.getElementById("notifSenderSaveBtn");
  if (errEl) { errEl.style.display = "none"; errEl.textContent = ""; }
  if (okEl) { okEl.style.display = "none"; okEl.textContent = ""; }
  if (saveBtn) saveBtn.style.display = "none";

  document.getElementById("notifSenderEmail").value = notifConfig.email || "";
  document.getElementById("notifSenderPass").value = notifConfig.has_password ? "********" : "";
  document.getElementById("notifSenderDisplay").value = notifConfig.sender_name || "N-Monitor Alerts";
  setNotifSenderSecurity(notifConfig.security_mode || "STARTTLS", false);

  document.getElementById("notifSenderModal").classList.add("open");
}

function closeNotifSenderModal() {
  document.getElementById("notifSenderModal").classList.remove("open");
}

function invalidateNotifSenderCheck() {
  notifSenderValidated = false;
  const okEl = document.getElementById("notifSenderOk");
  const saveBtn = document.getElementById("notifSenderSaveBtn");
  if (okEl) okEl.style.display = "none";
  if (saveBtn) saveBtn.style.display = "none";
}

function setNotifSenderSecurity(mode, invalidate = true) {
  const sec = mode === "SSL" ? "SSL" : "STARTTLS";
  const hidden = document.getElementById("notifSenderSecMode");
  if (hidden) hidden.value = sec;
  const btnTls = document.getElementById("notifSecTlsBtn");
  const btnSsl = document.getElementById("notifSecSslBtn");
  if (btnTls) btnTls.classList.toggle("active", sec === "STARTTLS");
  if (btnSsl) btnSsl.classList.toggle("active", sec === "SSL");
  if (invalidate) invalidateNotifSenderCheck();
}

async function validateNotifSenderStep() {
  const errEl = document.getElementById("notifSenderErr");
  const okEl = document.getElementById("notifSenderOk");
  const saveBtn = document.getElementById("notifSenderSaveBtn");
  const valBtn = document.getElementById("notifSenderValidateBtn");
  if (errEl) errEl.style.display = "none";
  if (okEl) okEl.style.display = "none";
  if (saveBtn) saveBtn.style.display = "none";
  notifSenderValidated = false;

  const email = (document.getElementById("notifSenderEmail")?.value || "").trim();
  const password = (document.getElementById("notifSenderPass")?.value || "").trim();
  const security_mode = document.getElementById("notifSenderSecMode")?.value || "STARTTLS";
  const smtp_port = security_mode === "SSL" ? 465 : 587;

  if (valBtn) { valBtn.disabled = true; valBtn.textContent = "Authenticating..."; }
  try {
    const res = await fetch(`${API_BASE}/notifications/validate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider: "gmail", email, password, security_mode, smtp_port })
    });
    const d = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (errEl) { errEl.textContent = d.detail || "Gmail SMTP authentication failed."; errEl.style.display = "block"; }
      return;
    }
    notifSenderValidated = true;
    if (okEl) {
      okEl.innerHTML = `<span>Gmail Authenticated</span> — ${escapeHtml(d.message || d.email)}`;
      okEl.style.display = "block";
    }
    if (saveBtn) saveBtn.style.display = "inline-flex";
  } catch (err) {
    if (errEl) { errEl.textContent = `Cannot reach backend API at ${API_BASE}.`; errEl.style.display = "block"; }
  } finally {
    if (valBtn) { valBtn.disabled = false; valBtn.textContent = "Authenticate"; }
  }
}

async function saveNotifSenderStep() {
  const errEl = document.getElementById("notifSenderErr");
  const saveBtn = document.getElementById("notifSenderSaveBtn");
  if (!notifSenderValidated) {
    if (errEl) { errEl.textContent = "Click Authenticate first."; errEl.style.display = "block"; }
    return;
  }

  const email = (document.getElementById("notifSenderEmail")?.value || "").trim();
  const password = (document.getElementById("notifSenderPass")?.value || "").trim();
  const sender_name = (document.getElementById("notifSenderDisplay")?.value || "N-Monitor Alerts").trim();
  const security_mode = document.getElementById("notifSenderSecMode")?.value || "STARTTLS";
  const smtp_port = security_mode === "SSL" ? 465 : 587;

  if (saveBtn) { saveBtn.disabled = true; saveBtn.textContent = "Saving..."; }
  try {
    const res = await fetch(`${API_BASE}/notifications/sender`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider: "gmail", email, password, sender_name, security_mode, smtp_port })
    });
    const d = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (errEl) { errEl.textContent = d.detail || "Failed to save Gmail sender."; errEl.style.display = "block"; }
      return;
    }
    if (d.config) notifConfig = d.config;
    notifErr = "";
    notifOk = `Gmail sender '${notifConfig.email}' authenticated and saved. You can now add recipient notification emails below.`;
    closeNotifSenderModal();
    renderPage(false);
    if (typeof showFwToast === "function") showFwToast("Gmail sender authenticated");
  } finally {
    if (saveBtn) { saveBtn.disabled = false; saveBtn.textContent = "Save Sender"; }
  }
}

async function resetNotifSender() {
  if (!confirm("Remove saved Gmail sender authentication?")) return;
  try {
    const res = await fetch(`${API_BASE}/notifications/sender`, { method: "DELETE" });
    if (res.ok) {
      const d = await res.json();
      if (d.config) notifConfig = d.config;
      notifOk = "Gmail sender credentials cleared.";
      notifErr = "";
      renderPage(false);
    }
  } catch (err) {
    notifErr = "Failed to clear Gmail sender.";
    renderPage(false);
  }
}

// ==================== PER-EMAIL EXPANDABLE SUBSCRIPTION MODAL ====================

let notifModalEditingId = "";
let notifModalDraftRcpt = "";
let notifModalDraftEnabled = true;
let notifModalSelectedCloud = null; // null | "OCI" | "AWS" | "AZURE" | "GCP" | "SNMP" | "FIREWALLS"

function _slotForCloudKey(cloudKey) {
  if (cloudKey === "oci_enabled") return "oci";
  if (cloudKey === "aws_enabled") return "aws";
  if (cloudKey === "snmp_enabled") return "snmp";
  if (cloudKey === "fw_enabled") return "firewalls";
  return "";
}

function selectNotifModalCloud(cloudCode) {
  _syncModalDraftInputs();
  notifModalSelectedCloud = cloudCode;
  if (cloudCode === "OCI" || cloudCode === "AWS" || cloudCode === "SNMP" || cloudCode === "FIREWALLS") {
    if (!notifModalEditingId) {
      // Strictly enable ONLY the clicked cloud/module (never mix with other clouds)
      notifSubDraftRules.oci_enabled = (cloudCode === "OCI");
      notifSubDraftRules.aws_enabled = (cloudCode === "AWS");
      notifSubDraftRules.snmp_enabled = (cloudCode === "SNMP");
      notifSubDraftRules.fw_enabled = (cloudCode === "FIREWALLS");
    } else {
      // If editing, ensure clicked cloud is enabled
      if (cloudCode === "OCI") notifSubDraftRules.oci_enabled = true;
      else if (cloudCode === "AWS") notifSubDraftRules.aws_enabled = true;
      else if (cloudCode === "SNMP") notifSubDraftRules.snmp_enabled = true;
      else if (cloudCode === "FIREWALLS") notifSubDraftRules.fw_enabled = true;
    }
  }
  renderNotifSubModalBody();
}

function toggleNotifScopeAccount(slot, acctId, checked) {
  _syncModalDraftInputs();
  const list = notifSubDraftScope[slot].accounts;
  const idx = list.indexOf(acctId);
  if (checked && idx === -1) list.push(acctId);
  else if (!checked && idx !== -1) list.splice(idx, 1);
  renderNotifSubModalBody();
}

function clearNotifScopeAccounts(slot) {
  _syncModalDraftInputs();
  notifSubDraftScope[slot].accounts = [];
  renderNotifSubModalBody();
}

function toggleNotifScopeResource(slot, resId, checked) {
  _syncModalDraftInputs();
  const list = notifSubDraftScope[slot].resources;
  const idx = list.indexOf(resId);
  if (checked && idx === -1) list.push(resId);
  else if (!checked && idx !== -1) list.splice(idx, 1);
  renderNotifSubModalBody();
}

function clearNotifScopeResources(slot) {
  _syncModalDraftInputs();
  notifSubDraftScope[slot].resources = [];
  renderNotifSubModalBody();
}

function addCustomNotifResourceFilter(slot) {
  _syncModalDraftInputs();
  const inp = document.getElementById(`notifCustomRes_${slot}`);
  const val = (inp?.value || "").trim();
  if (!val) return;
  if (!notifSubDraftScope[slot].resources.includes(val)) {
    notifSubDraftScope[slot].resources.push(val);
  }
  if (inp) inp.value = "";
  renderNotifSubModalBody();
}

function _syncModalDraftInputs() {
  const rcptEl = document.getElementById("subRcptEmail");
  const ruleNameEl = document.getElementById("subRuleName");
  const enEl = document.getElementById("subEnabled");
  const cpuEl = document.getElementById("sub_cpu_thresh");
  const memEl = document.getElementById("sub_mem_thresh");
  const cdEl = document.getElementById("sub_cooldown");
  if (rcptEl) notifModalDraftRcpt = rcptEl.value;
  if (ruleNameEl) notifSubDraftRuleName = ruleNameEl.value;
  if (enEl) notifModalDraftEnabled = !!enEl.checked;
  if (cpuEl) notifSubDraftRules.cpu_threshold_pct = Number(cpuEl.value) || 85;
  if (memEl) notifSubDraftRules.memory_threshold_pct = Number(memEl.value) || 85;
  if (cdEl) notifSubDraftRules.cooldown_minutes = Math.max(0, Number(cdEl.value ?? 15));
}

function toggleNotifGroupExpand(groupKey) {
  _syncModalDraftInputs();
  const isOpen = notifExpandedGroups.has(groupKey);
  if (isOpen) notifExpandedGroups.delete(groupKey);
  else notifExpandedGroups.add(groupKey);
  const nextOpen = !isOpen;
  const el = document.querySelector(`[data-notif-grp="${groupKey}"]`);
  if (el) {
    el.classList.toggle("expanded", nextOpen);
    const hintEl = el.querySelector("[data-notif-hint]");
    if (hintEl) {
      const cnt = hintEl.getAttribute("data-cnt") || "0";
      hintEl.textContent = `${cnt} resource type(s) under this service (click row to ${nextOpen ? "collapse" : "expand"})`;
    }
    return;
  }
  renderNotifSubModalBody();
}

function expandAllNotifGroups() {
  _syncModalDraftInputs();
  const visibleClouds = _getVisibleNotifClouds();
  visibleClouds.forEach(c => c.groups.forEach(g => notifExpandedGroups.add(g.key)));
  notifExpandedGroups.add("alert_thresholds");
  const groups = document.querySelectorAll("[data-notif-grp]");
  if (groups && groups.length > 0) {
    groups.forEach(el => {
      const gk = el.getAttribute("data-notif-grp");
      if (gk && gk.startsWith("scope_acct_")) return;
      el.classList.add("expanded");
      const hintEl = el.querySelector("[data-notif-hint]");
      if (hintEl) {
        const cnt = hintEl.getAttribute("data-cnt") || "0";
        hintEl.textContent = `${cnt} resource type(s) under this service (click row to collapse)`;
      }
    });
    return;
  }
  renderNotifSubModalBody();
}

function collapseAllNotifGroups() {
  _syncModalDraftInputs();
  notifExpandedGroups.clear();
  const groups = document.querySelectorAll("[data-notif-grp]");
  if (groups && groups.length > 0) {
    groups.forEach(el => {
      el.classList.remove("expanded");
      const hintEl = el.querySelector("[data-notif-hint]");
      if (hintEl) {
        const cnt = hintEl.getAttribute("data-cnt") || "0";
        hintEl.textContent = `${cnt} resource type(s) under this service (click row to expand)`;
      }
    });
    return;
  }
  renderNotifSubModalBody();
}

function setAllNotifAlerts(val) {
  _syncModalDraftInputs();
  const visibleClouds = _getVisibleNotifClouds();
  visibleClouds.forEach(c => {
    notifSubDraftRules[c.cloudKey] = val;
    c.groups.forEach(g => {
      notifSubDraftRules[g.key] = val;
      g.items.forEach(it => { notifSubDraftRules[it.key] = val; });
    });
  });
  renderNotifSubModalBody();
}

function _getVisibleNotifClouds() {
  if (notifModalSelectedCloud === "OCI") {
    return NOTIF_CLOUD_CATALOG.filter(c => c.cloudKey === "oci_enabled");
  }
  if (notifModalSelectedCloud === "AWS") {
    return NOTIF_CLOUD_CATALOG.filter(c => c.cloudKey === "aws_enabled");
  }
  if (notifModalSelectedCloud === "SNMP") {
    return NOTIF_CLOUD_CATALOG.filter(c => c.cloudKey === "snmp_enabled");
  }
  if (notifModalSelectedCloud === "FIREWALLS") {
    return NOTIF_CLOUD_CATALOG.filter(c => c.cloudKey === "fw_enabled");
  }
  return [];
}

function toggleNotifCloudMaster(cloudKey, checked) {
  _syncModalDraftInputs();
  notifSubDraftRules[cloudKey] = !!checked;
  const cloud = NOTIF_CLOUD_CATALOG.find(c => c.cloudKey === cloudKey);
  if (cloud) {
    cloud.groups.forEach(g => {
      notifSubDraftRules[g.key] = !!checked;
      g.items.forEach(it => { notifSubDraftRules[it.key] = !!checked; });
    });
  }
  renderNotifSubModalBody();
}

function toggleNotifGroupMaster(cloudKey, groupKey, checked) {
  _syncModalDraftInputs();
  notifSubDraftRules[groupKey] = !!checked;
  const cloud = NOTIF_CLOUD_CATALOG.find(c => c.cloudKey === cloudKey);
  const group = cloud?.groups.find(g => g.key === groupKey);
  if (group) {
    group.items.forEach(it => { notifSubDraftRules[it.key] = !!checked; });
  }
  if (checked) notifSubDraftRules[cloudKey] = true;
  else if (cloud) {
    notifSubDraftRules[cloudKey] = cloud.groups.some(g => g.items.some(it => notifSubDraftRules[it.key]));
  }
  renderNotifSubModalBody();
}

function toggleNotifLeafItem(cloudKey, groupKey, itemKey, checked) {
  _syncModalDraftInputs();
  notifSubDraftRules[itemKey] = !!checked;
  const cloud = NOTIF_CLOUD_CATALOG.find(c => c.cloudKey === cloudKey);
  const group = cloud?.groups.find(g => g.key === groupKey);
  if (group) {
    notifSubDraftRules[groupKey] = group.items.some(it => notifSubDraftRules[it.key]);
  }
  if (cloud) {
    notifSubDraftRules[cloudKey] = cloud.groups.some(g => g.items.some(it => notifSubDraftRules[it.key]));
  }
  renderNotifSubModalBody();
}

function _renderNotif4CloudLogosHtml() {
  const isOci = notifModalSelectedCloud === "OCI";
  const isAws = notifModalSelectedCloud === "AWS";
  const isFw = notifModalSelectedCloud === "FIREWALLS";
  const isSnmp = notifModalSelectedCloud === "SNMP";
  const isAz = notifModalSelectedCloud === "AZURE";
  const isGcp = notifModalSelectedCloud === "GCP";

  return `
    <div class="notif-cloud-logo-grid" role="group" aria-label="Select Cloud or Monitor">
      <button type="button" class="notif-cloud-logo-btn cloud-tile-oci ${isOci ? "active" : ""}" onclick="selectNotifModalCloud('OCI')" title="Click Oracle Cloud logo to select OCI notifications">
        <span class="cloud-neon-logo">
          <svg width="48" height="28" viewBox="0 0 64 36" fill="none" aria-label="Oracle logo">
            <rect x="3" y="4" width="58" height="28" rx="14" stroke="#ef4444" stroke-width="5.5"/>
          </svg>
        </span>
        <span class="notif-cloud-title">Oracle Cloud</span>
        ${isOci ? `<span class="badge-active" style="font-size:11.5px;">Selected</span>` : ""}
      </button>

      <button type="button" class="notif-cloud-logo-btn cloud-tile-aws ${isAws ? "active" : ""}" onclick="selectNotifModalCloud('AWS')" title="Select AWS notifications">
        <span class="cloud-neon-logo">
          <svg width="52" height="32" viewBox="0 0 256 150" fill="none" aria-label="AWS logo">
            <path fill="var(--aws-wordmark)" fill-rule="evenodd" d="M72.392 55.438c0 3.137.34 5.68.933 7.545a45.4 45.4 0 0 0 2.712 6.103c.424.678.593 1.356.593 1.95 0 .847-.508 1.695-1.61 2.543l-5.34 3.56c-.763.509-1.526.763-2.205.763-.847 0-1.695-.424-2.543-1.187a26 26 0 0 1-3.051-3.984c-.848-1.44-1.696-3.052-2.628-5.001q-9.919 11.697-24.922 11.698c-7.12 0-12.8-2.035-16.954-6.103-4.153-4.07-6.272-9.495-6.272-16.276 0-7.205 2.543-13.054 7.714-17.462 5.17-4.408 12.037-6.612 20.768-6.612 2.882 0 5.849.254 8.985.678 3.137.424 6.358 1.102 9.749 1.865V29.33c0-6.443-1.357-10.935-3.985-13.563-2.712-2.628-7.29-3.9-13.817-3.9-2.967 0-6.018.34-9.155 1.103s-6.188 1.695-9.155 2.882c-1.356.593-2.373.932-2.967 1.102s-1.017.254-1.356.254c-1.187 0-1.78-.848-1.78-2.628v-4.154c0-1.356.17-2.373.593-2.966.424-.594 1.187-1.187 2.374-1.78q4.45-2.29 10.68-3.815C33.908.763 38.316.255 42.978.255c10.088 0 17.463 2.288 22.21 6.866 4.662 4.577 7.036 11.528 7.036 20.853v27.464zM37.976 68.323c2.798 0 5.68-.508 8.731-1.526 3.052-1.017 5.765-2.882 8.053-5.425 1.357-1.61 2.374-3.39 2.882-5.425.509-2.034.848-4.493.848-7.375v-3.56a71 71 0 0 0-7.799-1.441 64 64 0 0 0-7.968-.509c-5.68 0-9.833 1.102-12.63 3.391s-4.154 5.51-4.154 9.748c0 3.984 1.017 6.951 3.136 8.986 2.035 2.119 5.002 3.136 8.901 3.136m68.069 9.155c-1.526 0-2.543-.254-3.221-.848-.678-.508-1.272-1.695-1.78-3.305L81.124 7.799c-.51-1.696-.764-2.798-.764-3.391 0-1.356.678-2.12 2.035-2.12h6.104c1.187 0 1.95.423 2.289 1.271l14.498 55.035 13.99-55.035c.34-.848 1.103-1.271 2.289-1.271h5.341c1.187 0 1.95.423 2.289 1.271l14.075 55.035 14.497-55.035c.34-.848 1.103-1.271 2.29-1.271h6.103c1.356 0 2.035.764 2.035 2.12 0 .508-.255 1.61-.764 3.305l-19.499 65.374c-.509 1.61-1.103 2.712-1.78 3.305-.678.594-1.696.848-3.222.848h-6.273c-1.187 0-1.95-.424-2.289-1.272l-14.328-54.191-14.329 54.191c-.339.848-1.102 1.272-2.288 1.272zm94.551.848c-6.105 0-11.192-1.441-15.261-4.323-4.07-2.967-6.952-7.123-8.647-12.463-.424-1.272-.254-2.12.508-2.543l5.086-2.374c.848-.424 1.696-.339 2.543.255 2.374 1.526 4.952 2.713 7.739 3.561 2.787.848 5.626 1.272 8.518 1.272 4.324 0 7.714-.764 10.173-2.289 2.459-1.526 3.689-3.73 3.689-6.612 0-2.12-1.018-3.816-3.052-5.086-2.035-1.272-5.17-2.374-9.404-3.306l-6.103-1.356c-6.104-1.356-10.596-3.56-13.477-6.612-2.882-3.052-4.323-7.037-4.323-11.954 0-5.172 2.035-9.404 6.103-12.7 4.07-3.306 9.58-4.951 16.531-4.951 5.257 0 10.003 1.186 14.238 3.56 4.235 2.374 7.29 5.68 9.155 9.92.424.932.34 1.78-.254 2.542l-4.494 3.052c-.678.509-1.441.593-2.288.254a23.9 23.9 0 0 0-6.784-2.882c-2.374-.509-4.833-.764-7.376-.764-3.732 0-6.7.678-8.902 2.035-2.204 1.357-3.305 3.222-3.305 5.596 0 1.78 1.017 3.222 3.051 4.324 2.035 1.103 4.919 2.035 8.647 2.798l6.103 1.272c6.529 1.356 11.277 3.56 14.244 6.612s4.45 6.952 4.45 11.784c0 5.426-2.12 9.782-6.359 13.072s-10.131 4.935-17.635 4.935z"/>
            <path fill="#FF9900" d="M225.4 109.7c-26.6 19.6-65.2 30.1-98.4 30.1-46.5 0-88.4-17.2-120.1-45.8-2.5-2.2-.3-5.3 2.7-3.6 34.2 19.9 76.5 31.9 120.2 31.9 29.5 0 61.9-6.1 91.8-18.8 4.5-1.9 8.2 2.9 3.8 6.2z"/>
            <path fill="#FF9900" d="M236.5 97c-3.4-4.3-22.4-2.1-31-1-2.6.3-3-2-.7-3.6 15.1-10.7 40-7.6 42.9-4 2.9 3.6-.8 28.9-15.1 40.9-2.2 1.8-4.3.9-3.3-1.6 3.2-8 10.6-26.3 7.2-30.7z"/>
          </svg>
        </span>
        <span class="notif-cloud-title">AWS</span>
        ${isAws ? `<span class="badge-active" style="font-size:11.5px;">Selected</span>` : ""}
      </button>

      <button type="button" class="notif-cloud-logo-btn cloud-tile-fw ${isFw ? "active" : ""}" onclick="selectNotifModalCloud('FIREWALLS')" title="Select Firewalls & Threat Intel notifications">
        <span class="cloud-neon-logo">
          <svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="#e11d48" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-label="Firewalls logo">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            <path d="M9 12l2 2 4-4"/>
          </svg>
        </span>
        <span class="notif-cloud-title">Firewalls</span>
        ${isFw ? `<span class="badge-active" style="font-size:11.5px;">Selected</span>` : ""}
      </button>

      <button type="button" class="notif-cloud-logo-btn cloud-tile-snmp ${isSnmp ? "active" : ""}" onclick="selectNotifModalCloud('SNMP')" title="Select SNMP & Host notifications">
        <span class="cloud-neon-logo">
          <svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="#14b8a6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-label="SNMP logo">
            <polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>
          </svg>
        </span>
        <span class="notif-cloud-title">SNMP Hosts</span>
        ${isSnmp ? `<span class="badge-active" style="font-size:11.5px;">Selected</span>` : ""}
      </button>

      <button type="button" class="notif-cloud-logo-btn cloud-tile-azure ${isAz ? "active" : ""}" onclick="selectNotifModalCloud('AZURE')" title="Azure notifications — Coming Soon">
        <span class="cloud-neon-logo">
          <svg width="36" height="34" viewBox="0 0 96 96" fill="none" aria-label="Azure logo">
            <path d="M33.3 8.5h25.4L32.4 86.2c-.6 1.7-2.2 2.8-4 2.8H8.6c-2.4 0-4.1-2.3-3.3-4.6L29.3 11.3c.6-1.7 2.2-2.8 4-2.8z" fill="#0078D4"/>
            <path d="M71.2 61.5H31.8c-1.8 0-2.7 2.2-1.4 3.4l25.5 23.8c.8.8 1.9 1.2 3 1.2h22.5l-10.2-28.4z" fill="#0078D4"/>
            <path d="M66.7 11.3c-.6-1.7-2.2-2.8-4-2.8H33.6c1.8 0 3.4 1.1 4 2.8l24 73.1c.8 2.3-.9 4.6-3.3 4.6h29.1c2.4 0 4.1-2.3 3.3-4.6L66.7 11.3z" fill="#3CCBF4"/>
          </svg>
        </span>
        <span class="notif-cloud-title">Azure</span>
        <span class="badge-soon" style="font-size:11.5px;">Coming Soon</span>
      </button>

      <button type="button" class="notif-cloud-logo-btn cloud-tile-gcp ${isGcp ? "active" : ""}" onclick="selectNotifModalCloud('GCP')" title="GCP notifications — Coming Soon">
        <span class="cloud-neon-logo">
          <svg width="40" height="32" viewBox="0 0 48 40" fill="none" aria-label="GCP logo">
            <path d="M30 14 A10 10 0 0 0 13 18" stroke="#EA4335" stroke-width="3.8" fill="none" stroke-linecap="round"/>
            <path d="M30 14 A8 8 0 0 1 33 34" stroke="#4285F4" stroke-width="3.8" fill="none" stroke-linecap="round"/>
            <path d="M15 34 L33 34" stroke="#34A853" stroke-width="3.8" fill="none" stroke-linecap="round"/>
            <path d="M13 18 A8 8 0 0 0 15 34" stroke="#FBBC05" stroke-width="3.8" fill="none" stroke-linecap="round"/>
          </svg>
        </span>
        <span class="notif-cloud-title">GCP</span>
        <span class="badge-soon" style="font-size:11.5px;">Coming Soon</span>
      </button>
    </div>
  `;
}

function _renderNotifScopeSelectorHtml(cloud) {
  const slot = _slotForCloudKey(cloud.cloudKey);
  if (!slot) return "";
  const cat = notifDynamicCatalog[slot] || { accounts: [], resources: [] };
  const accounts = Array.isArray(cat.accounts) ? cat.accounts : [];
  if (accounts.length === 0) return "";
  const selAccts = notifSubDraftScope[slot]?.accounts || [];

  const acctGroupKey = `scope_acct_${slot}`;
  const acctOpen = notifExpandedGroups.has(acctGroupKey);

  const acctTableRows = accounts.map(a => {
    const checked = selAccts.includes(a.id);
    return `
      <tr>
        <td style="width:42px;text-align:center;"><input type="checkbox" ${checked ? "checked" : ""} onchange="toggleNotifScopeAccount('${slot}', '${escapeAttr(a.id)}', this.checked)" /></td>
        <td><span>${escapeHtml(a.label)}</span></td>
        <td style="font-family:Calibri,Arial,sans-serif;font-weight:400;font-size:12px;">${escapeHtml(a.id)}</td>
        <td>${escapeHtml(a.region || "-")}</td>
      </tr>
    `;
  }).join("");

  return `
    <div style="margin-bottom:10px;">
      <div class="sub-group-card notif-smooth-card ${acctOpen ? "expanded" : ""}" data-notif-grp="${acctGroupKey}" style="border-radius:8px;overflow:hidden;">
        <div class="sub-group-header" style="cursor:pointer;display:flex;align-items:center;justify-content:space-between;padding:8px 12px;" onclick="toggleNotifGroupExpand('${acctGroupKey}')">
          <div style="display:flex;align-items:center;gap:8px;">
            ${chevronSvg()}
            <span class="color-pill pill-neutral">Configured Accounts / Locations Scope (${accounts.length})</span>
          </div>
          <div style="display:flex;align-items:center;gap:6px;" onclick="event.stopPropagation();">
            <span class="color-pill ${selAccts.length ? "pill-vcn" : "pill-neutral"}">${selAccts.length ? `${selAccts.length} Selected` : "All Accounts"}</span>
            ${selAccts.length ? `<button type="button" class="btn-secondary" style="padding:2px 8px;font-size:11.5px;" onclick="clearNotifScopeAccounts('${slot}')">Reset to All</button>` : ""}
          </div>
        </div>
        <div class="notif-smooth-body">
          <div class="notif-smooth-body-inner">
            <div style="padding:10px;background:var(--bg-subtle);border-top:1px solid var(--border-color);">
              <div class="table-wrap">
                <table>
                  <thead><tr><th style="width:42px;text-align:center;">✓</th><th>Account / Tenancy / Site</th><th>Identifier</th><th>Region</th></tr></thead>
                  <tbody>${acctTableRows}</tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  `;
}

function renderNotifSubModalBody() {
  const existing = notifModalEditingId
    ? (notifConfig.subscriptions || []).find(s => s.id === notifModalEditingId)
    : null;

  const logosHtml = _renderNotif4CloudLogosHtml();
  const visibleClouds = _getVisibleNotifClouds();

  if (!notifModalSelectedCloud || visibleClouds.length === 0) {
    if (notifModalSelectedCloud === "AZURE" || notifModalSelectedCloud === "GCP") {
      const label = notifModalSelectedCloud === "AZURE" ? "Microsoft Azure" : "Google Cloud (GCP)";
      document.getElementById("notifSubModalBody").innerHTML = `
        <div style="display:flex;flex-direction:column;gap:14px;">
          ${logosHtml}
          <div class="coming-soon-box" style="margin:6px 0;">
            <h3>${escapeHtml(label)} Notifications — Coming Soon</h3>
            <p>${escapeHtml(label)} collectors and alerts are not active yet. Please select <span>Oracle Cloud</span>, <span>AWS</span>, <span>Firewalls</span>, or <span>SNMP Hosts</span> above.</p>
          </div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn-secondary" onclick="closeNotifSubModal()">Cancel</button>
        </div>
      `;
      return;
    }

    document.getElementById("notifSubModalBody").innerHTML = `
      <div id="notifSubErr" class="alert-error" style="display:none;margin-bottom:12px;"></div>
      <div style="display:flex;flex-direction:column;gap:14px;">
        <div style="font-size:13.5px;color:var(--text-secondary);">Click a logo below to select its configured alerts and add a recipient email.</div>
        ${logosHtml}
      </div>
      <div class="modal-footer">
        <button type="button" class="btn-secondary" onclick="closeNotifSubModal()">Cancel</button>
      </div>
    `;
    return;
  }

  const cloud = visibleClouds[0];
  const cloudEnabled = !!notifSubDraftRules[cloud.cloudKey];
  const totalLeaf = cloud.groups.reduce((s, g) => s + g.items.length, 0);
  const activeLeaf = cloud.groups.reduce((s, g) => s + g.items.filter(it => notifSubDraftRules[it.key]).length, 0);
  const scopeHtml = _renderNotifScopeSelectorHtml(cloud);
  const groupCounts = notifDynamicCatalog.group_counts || {};
  const itemCounts = notifDynamicCatalog.item_counts || {};

  const serviceTableRows = cloud.groups.map(g => {
    const isOpen = notifExpandedGroups.has(g.key);
    const selCount = g.items.filter(it => notifSubDraftRules[it.key]).length;
    const gChecked = selCount > 0 && !!notifSubDraftRules[g.key];
    const gTotal = Number(groupCounts[g.key] ?? 0);

    const childRows = g.items.map(it => {
      const checked = !!notifSubDraftRules[it.key];
      const iTotal = Number(itemCounts[it.key] ?? 0);
      return `
        <div class="notif-tbl-cols notif-tbl-child">
          <div style="text-align:center;border-left:4px solid transparent;">
            <input type="checkbox" ${checked ? "checked" : ""} onchange="toggleNotifLeafItem('${cloud.cloudKey}', '${g.key}', '${it.key}', this.checked)" />
          </div>
          <div style="padding-left:34px;">
            <span style="display:inline-flex;align-items:center;gap:9px;">
              <span style="width:6px;height:6px;border-radius:50%;background:var(--text-muted);opacity:0.65;flex-shrink:0;"></span>
              <span style="font-weight:400;font-size:13.5px;color:var(--text-primary);">${escapeHtml(it.label)}</span>
            </span>
          </div>
          <div>
            <span class="color-pill pill-neutral">${iTotal}</span>
          </div>
          <div class="notif-trigger-text">${escapeHtml(it.desc)}</div>
          <div><span class="status-pill ${checked ? "status-enabled" : "status-disabled"}">${checked ? "Enabled" : "Off"}</span></div>
        </div>
      `;
    }).join("");

    return `
      <div class="notif-tbl-group ${isOpen ? "expanded" : ""}" data-notif-grp="${g.key}">
        <div class="notif-tbl-cols notif-tbl-parent" onclick="toggleNotifGroupExpand('${g.key}')">
          <div style="text-align:center;border-left:4px solid ${cloud.accent || "#2563eb"};" onclick="event.stopPropagation();">
            <input type="checkbox" ${gChecked ? "checked" : ""} onchange="toggleNotifGroupMaster('${cloud.cloudKey}', '${g.key}', this.checked)" />
          </div>
          <div>
            <span style="display:inline-flex;align-items:center;gap:8px;font-weight:400;font-size:13.5px;">
              <span class="notif-tbl-chevron">${chevronSvg()}</span>
              <span class="color-pill ${g.pill}" style="font-weight:400;">${escapeHtml(g.label)}</span>
              <span style="font-size:11px;text-transform:uppercase;letter-spacing:0.4px;color:var(--text-muted);font-weight:400;">Service</span>
            </span>
          </div>
          <div>
            <span class="color-pill pill-neutral" style="font-weight:400;">${gTotal} Total</span>
          </div>
          <div class="notif-trigger-hint" data-notif-hint data-cnt="${g.items.length}">${g.items.length} resource type(s) under this service (click row to ${isOpen ? "collapse" : "expand"})</div>
          <div>
            <span class="status-pill ${selCount > 0 ? "status-enabled" : "status-disabled"}">${selCount}/${g.items.length} Active</span>
          </div>
        </div>
        <div class="notif-tbl-collapse">
          <div class="notif-tbl-collapse-inner">${childRows}</div>
        </div>
      </div>
    `;
  }).join("");

  const threshOpen = notifExpandedGroups.has("alert_thresholds");
  const cpuVal = notifSubDraftRules.cpu_threshold_pct ?? 85;
  const memVal = notifSubDraftRules.memory_threshold_pct ?? 85;
  const cdVal = notifSubDraftRules.cooldown_minutes ?? 15;
  const thresholdsBox = `
    <div class="sub-group-card notif-smooth-card ${threshOpen ? "expanded" : ""}" data-notif-grp="alert_thresholds" style="border-radius:8px;overflow:hidden;margin-top:10px;">
      <div class="sub-group-header" style="cursor:pointer;display:flex;align-items:center;justify-content:space-between;padding:8px 12px;" onclick="toggleNotifGroupExpand('alert_thresholds')">
        <div style="display:flex;align-items:center;gap:8px;">
          ${chevronSvg()}
          <span class="color-pill pill-rt">Alert Thresholds (${escapeHtml(cloud.title)})</span>
        </div>
        <span class="color-pill pill-neutral" style="font-size:11.5px;">CPU ${cpuVal}% · Mem ${memVal}% · Cooldown ${cdVal}m</span>
      </div>
      <div class="notif-smooth-body">
        <div class="notif-smooth-body-inner">
          <div style="padding:10px;background:var(--bg-subtle);border-top:1px solid var(--border-color);">
            <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px;">
              <div><label class="fw-label">CPU Threshold (%)</label><input type="text" id="sub_cpu_thresh" value="${escapeAttr(String(cpuVal))}" /></div>
              <div><label class="fw-label">Memory Threshold (%)</label><input type="text" id="sub_mem_thresh" value="${escapeAttr(String(memVal))}" /></div>
              <div><label class="fw-label">Cooldown (Minutes)</label><input type="text" id="sub_cooldown" value="${escapeAttr(String(cdVal))}" /></div>
            </div>
          </div>
        </div>
      </div>
    </div>
  `;

  document.getElementById("notifSubModalBody").innerHTML = `
    <div id="notifSubErr" class="alert-error" style="display:none;margin-bottom:12px;"></div>
    <div style="display:flex;flex-direction:column;gap:14px;">
      ${logosHtml}
      <div class="fw-panel-card" style="padding:12px 16px;margin-bottom:0;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;">
        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
          <span class="color-pill" style="background:rgba(234,67,53,0.12);color:#ea4335;">Gmail Sender</span>
          <span>${escapeHtml(notifConfig.email)}</span>
          <span class="field-hint">(${escapeHtml(notifConfig.sender_name || "N-Monitor Alerts")})</span>
          <span class="status-pill status-enabled">Authenticated</span>
        </div>
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
          <button type="button" class="btn-secondary" onclick="expandAllNotifGroups()">Expand All</button>
          <button type="button" class="btn-secondary" onclick="collapseAllNotifGroups()">Collapse All</button>
          <button type="button" class="btn-secondary" onclick="setAllNotifAlerts(true)">Select All</button>
          <button type="button" class="btn-secondary" onclick="setAllNotifAlerts(false)">Clear All</button>
        </div>
      </div>

      <div class="form-grid" style="grid-template-columns:2fr 1fr;align-items:end;">
        <div class="form-group">
          <label for="subRcptEmail">Recipient Email Address *</label>
          <input type="email" id="subRcptEmail" value="${escapeAttr(notifModalDraftRcpt)}" placeholder="e.g. netops@company.com" />
        </div>
        <div class="form-group">
          <label class="checkbox-inline" style="padding:9px 12px;border:1px solid var(--border-color);border-radius:7px;background:var(--bg-card-tint);width:100%;">
            <input type="checkbox" id="subEnabled" ${notifModalDraftEnabled ? "checked" : ""} />
            <span>Enable Alerts for This Recipient</span>
          </label>
        </div>
      </div>

      <div class="line-section ${cloud.cardClass}" style="padding:14px;">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:10px;padding-bottom:8px;border-bottom:1px solid var(--border-color);flex-wrap:wrap;">
          <div>
            <div style="font-size:15.5px;font-weight:400;color:${cloud.accent};">${escapeHtml(cloud.title)} — Configured Services &amp; Resources</div>
            <div style="font-size:12px;color:var(--text-muted);">Only ${escapeHtml(cloud.title)} alerts selected below will be sent to this receiver (${activeLeaf} of ${totalLeaf} triggers enabled)</div>
          </div>
          <label class="checkbox-inline" style="padding:4px 10px;border:1px solid var(--border-color);border-radius:6px;background:var(--bg-card-tint);">
            <input type="checkbox" ${cloudEnabled ? "checked" : ""} onchange="toggleNotifCloudMaster('${cloud.cloudKey}', this.checked)" />
            <span style="font-size:12.5px;">Select All ${escapeHtml(cloud.title)}</span>
          </label>
        </div>

        ${scopeHtml}

        <div class="notif-tbl-wrap">
          <div class="notif-tbl-cols notif-tbl-head">
            <div style="text-align:center;">✓</div>
            <div>Service / Resource Component</div>
            <div>Existed Resources</div>
            <div>Alert Trigger Condition</div>
            <div>Status</div>
          </div>
          <div>${serviceTableRows}</div>
        </div>

        ${thresholdsBox}
      </div>
    </div>
    <div class="modal-footer">
      <button type="button" class="btn-secondary" onclick="closeNotifSubModal()">Cancel</button>
      <button type="button" class="btn-primary" id="notifSubSaveBtn" onclick="saveNotifSubscription('${escapeAttr(notifModalEditingId)}')">${existing ? "Save Changes" : "Add Notification Email"}</button>
    </div>
  `;
}

function openNotifSubModal(subId = "") {
  if (!notifConfig.authenticated) {
    openNotifSenderModal();
    return;
  }
  fetchNotificationsCatalog(true);
  const existing = subId ? (notifConfig.subscriptions || []).find(s => s.id === subId) : null;
  notifModalEditingId = subId || "";
  notifModalDraftRcpt = existing ? existing.recipient_email : "";
  notifSubDraftRuleName = existing ? (existing.rule_name || "") : "";
  notifModalDraftEnabled = existing ? !!existing.enabled : true;
  notifModalResSearch = { oci: "", aws: "", snmp: "", firewalls: "" };
  if (existing) {
    notifSubDraftRules = { ...NOTIF_DEFAULT_RULES, ...(existing.rules || {}) };
    notifSubDraftScope = _cloneNotifScope(existing.scope);
    if (existing.rules?.aws_enabled) notifModalSelectedCloud = "AWS";
    else if (existing.rules?.oci_enabled) notifModalSelectedCloud = "OCI";
    else if (existing.rules?.fw_enabled) notifModalSelectedCloud = "FIREWALLS";
    else if (existing.rules?.snmp_enabled) notifModalSelectedCloud = "SNMP";
    else notifModalSelectedCloud = "OCI";
  } else {
    // New rules start strictly isolated: no cloud/module pre-enabled until chosen
    notifSubDraftRules = {
      ...NOTIF_DEFAULT_RULES,
      oci_enabled: false,
      aws_enabled: false,
      snmp_enabled: false,
      fw_enabled: false
    };
    notifSubDraftScope = _emptyNotifScope();
    notifModalSelectedCloud = null;
  }
  notifExpandedGroups.clear();

  document.getElementById("notifSubModalTitle").textContent = existing
    ? `Edit Notification Rule: ${existing.recipient_email}`
    : "Add Notification Email & Select Alerts";

  renderNotifSubModalBody();
  document.getElementById("notifSubModal").classList.add("open");
}

function closeNotifSubModal() {
  document.getElementById("notifSubModal").classList.remove("open");
}

async function saveNotifSubscription(subId = "") {
  _syncModalDraftInputs();
  const errEl = document.getElementById("notifSubErr");
  const btn = document.getElementById("notifSubSaveBtn");
  if (errEl) errEl.style.display = "none";

  const recipient_email = (notifModalDraftRcpt || "").trim();
  if (!recipient_email || !recipient_email.includes("@")) {
    if (errEl) { errEl.textContent = "Enter a valid recipient email address."; errEl.style.display = "block"; }
    return;
  }

  const anyModuleEnabled = ["oci_enabled", "aws_enabled", "snmp_enabled", "fw_enabled"].some(k => !!notifSubDraftRules[k]);
  if (!anyModuleEnabled) {
    if (errEl) { errEl.textContent = "Select at least one cloud or module (Oracle Cloud, AWS, SNMP, or Firewalls) for this rule."; errEl.style.display = "block"; }
    return;
  }

  const payload = {
    recipient_email,
    rule_name: (notifSubDraftRuleName || "").trim(),
    enabled: !!notifModalDraftEnabled,
    rules: { ...notifSubDraftRules },
    scope: _cloneNotifScope(notifSubDraftScope)
  };

  if (btn) { btn.disabled = true; btn.textContent = "Saving..."; }
  try {
    const url = subId
      ? `${API_BASE}/notifications/subscriptions/${encodeURIComponent(subId)}`
      : `${API_BASE}/notifications/subscriptions`;
    const res = await fetch(url, {
      method: subId ? "PUT" : "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const d = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (errEl) { errEl.textContent = d.detail || "Failed to save notification rule."; errEl.style.display = "block"; }
      return;
    }
    if (d.config) notifConfig = d.config;
    notifErr = "";
    notifOk = `Notification alerts configured for '${recipient_email}'.`;
    closeNotifSubModal();
    renderPage(false);
    if (typeof showFwToast === "function") showFwToast("Notification email saved");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = subId ? "Save Changes" : "Add Notification Email"; }
  }
}

async function toggleNotifSub(subId) {
  try {
    const res = await fetch(`${API_BASE}/notifications/subscriptions/${encodeURIComponent(subId)}/toggle`, { method: "PATCH" });
    if (res.ok) {
      const d = await res.json();
      if (d.config) notifConfig = d.config;
      renderPage(false);
    }
  } catch (err) {
    notifErr = "Failed to toggle notification subscription.";
    renderPage(false);
  }
}

async function deleteNotifSub(subId, rcpt) {
  if (!confirm(`Delete notification rule for '${rcpt}'?`)) return;
  try {
    const res = await fetch(`${API_BASE}/notifications/subscriptions/${encodeURIComponent(subId)}`, { method: "DELETE" });
    if (res.ok) {
      const d = await res.json();
      if (d.config) notifConfig = d.config;
      notifOk = `Removed notification rule for '${rcpt}'.`;
      renderPage(false);
    }
  } catch (err) {
    notifErr = "Failed to delete notification rule.";
    renderPage(false);
  }
}

let notifTestingTargetKey = "";
let notifExpandedRecipients = new Set();

async function sendTestToSub(rcpt, subId = "") {
  notifErr = "";
  notifOk = "";
  const targetKey = subId ? `sub:${subId}` : `rcpt:${String(rcpt || "").trim().toLowerCase()}`;
  notifTestingTargetKey = targetKey;
  renderPage(false);
  try {
    const payload = subId ? { recipient_email: rcpt, sub_id: subId } : { recipient_email: rcpt };
    const res = await fetch(`${API_BASE}/notifications/test`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const d = await res.json().catch(() => ({}));
    if (!res.ok) {
      notifErr = d.detail || `Failed to send test email to ${rcpt}.`;
    } else {
      if (Array.isArray(d.logs)) notifLogs = d.logs;
      notifOk = d.message || `Test email sent to ${rcpt}.`;
      if (typeof showFwToast === "function") showFwToast(`Test email sent to ${rcpt}`);
    }
  } catch (err) {
    notifErr = `Cannot reach backend API at ${API_BASE}.`;
  } finally {
    notifTestingTargetKey = "";
    renderPage(false);
  }
}

function toggleNotifRecipientExpand(rcptKey) {
  if (notifExpandedRecipients.has(rcptKey)) notifExpandedRecipients.delete(rcptKey);
  else notifExpandedRecipients.add(rcptKey);
  const rowEl = document.querySelector(`.notif-tbl-group[data-notif-rcpt="${CSS.escape(rcptKey)}"]`);
  if (rowEl) {
    const isOpen = notifExpandedRecipients.has(rcptKey);
    rowEl.classList.toggle("expanded", isOpen);
    const hintEl = rowEl.querySelector("[data-rcpt-hint]");
    if (hintEl) {
      const cnt = hintEl.getAttribute("data-cnt") || "0";
      hintEl.textContent = `${cnt} rule(s) configured — click to ${isOpen ? "collapse" : "expand"} details`;
    }
    return;
  }
  renderPage(false);
}

// ==================== SETTINGS -> NOTIFICATIONS VIEW ====================

function _buildSubAlertPills(rules, scope) {
  const r = rules || {};
  const sc = scope || {};
  const pills = [];
  NOTIF_CLOUD_CATALOG.forEach(cloud => {
    if (r[cloud.cloudKey] === false) return;
    const enabledNames = [];
    cloud.groups.forEach(g => {
      if (r[g.key] === false) return;
      g.items.forEach(it => {
        if (r[it.key] !== false) enabledNames.push(it.label.split(" (")[0]);
      });
    });
    if (!enabledNames.length) return;
    const total = cloud.groups.reduce((s, g) => s + g.items.length, 0);
    const shortTag = cloud.cloudKey === "oci_enabled"
      ? "OCI"
      : (cloud.cloudKey === "aws_enabled" ? "AWS" : (cloud.cloudKey === "fw_enabled" ? "Firewalls" : "SNMP"));
    const cls = cloud.cloudKey === "oci_enabled"
      ? "pill-vcn"
      : (cloud.cloudKey === "aws_enabled" ? "pill-sec" : (cloud.cloudKey === "fw_enabled" ? "pill-sec" : "pill-subnet"));
    const summary = enabledNames.length === total
      ? `All (${total})`
      : `${enabledNames.slice(0, 3).join(", ")}${enabledNames.length > 3 ? ` +${enabledNames.length - 3}` : ""}`;
    const slot = _slotForCloudKey(cloud.cloudKey);
    const sAccts = sc[slot]?.accounts || [];
    const sRes = sc[slot]?.resources || [];
    let scopeSuffix = "";
    if (sAccts.length > 0) scopeSuffix += ` · Acct: ${sAccts.length}`;
    if (sRes.length > 0) scopeSuffix += ` · Res: ${sRes.length}`;
    pills.push(`<span class="color-pill ${cls}" title="${escapeAttr(enabledNames.join(", ") + (sRes.length ? " | Resources: " + sRes.join(", ") : ""))}">${shortTag}: ${escapeHtml(summary)}${escapeHtml(scopeSuffix)}</span>`);
  });
  pills.push(`<span class="color-pill pill-neutral">CPU≥${r.cpu_threshold_pct ?? 85}% · Mem≥${r.memory_threshold_pct ?? 85}%</span>`);
  return pills.join(" ");
}

function renderNotificationsSettingsTab(settingsTabsHtml, stageClass) {
  const isAuthed = !!notifConfig.authenticated && !!notifConfig.email;
  const subs = notifConfig.subscriptions || [];

  const errHtml = notifErr ? `<div class="alert-error"><span>${escapeHtml(notifErr)}</span></div>` : "";
  const okHtml = notifOk ? `<div class="alert-success"><span>${escapeHtml(notifOk)}</span></div>` : "";

  // Group configured subscriptions by Recipient Email (collapsed by default)
  const rcptGroups = [];
  const rcptMap = new Map();
  subs.forEach(s => {
    const emailRaw = String(s.recipient_email || "").trim();
    const key = emailRaw.toLowerCase();
    if (!rcptMap.has(key)) {
      const grp = { key, email: emailRaw, items: [] };
      rcptMap.set(key, grp);
      rcptGroups.push(grp);
    }
    rcptMap.get(key).items.push(s);
  });

  const subsRowsHtml = rcptGroups.length === 0
    ? `<div style="text-align:center;color:var(--text-muted);padding:20px;">
        ${isAuthed
          ? "No notification recipient emails configured yet. Click <span>+ Add Notification Email</span> to choose which alerts to send to an email address."
          : "Authenticate Gmail Sender above first, then click <span>+ Add Notification Email</span> to configure per-email alert rules."}
      </div>`
    : rcptGroups.map(grp => {
        const isOpen = notifExpandedRecipients.has(grp.key);
        const activeItems = grp.items.filter(it => !!it.enabled);
        const activeCount = activeItems.length;
        const totalCount = grp.items.length;
        const rcptTargetKey = `rcpt:${grp.key}`;
        const isRcptTesting = notifTestingTargetKey === rcptTargetKey;

        // Combined cloud summary pills for the collapsed recipient header
        const summaryPills = [];
        grp.items.forEach(s => {
          const r = s.rules || {};
          NOTIF_CLOUD_CATALOG.forEach(cloud => {
            if (r[cloud.cloudKey] === false) return;
            const enabledCount = cloud.groups.reduce((acc, g) => {
              if (r[g.key] === false) return acc;
              return acc + g.items.filter(it => r[it.key] !== false).length;
            }, 0);
            if (!enabledCount) return;
            const shortTag = cloud.cloudKey === "oci_enabled"
              ? "OCI"
              : (cloud.cloudKey === "aws_enabled" ? "AWS" : (cloud.cloudKey === "fw_enabled" ? "Firewalls" : "SNMP"));
            const cls = s.enabled
              ? (cloud.cloudKey === "oci_enabled" ? "pill-vcn" : (cloud.cloudKey === "aws_enabled" ? "pill-sec" : (cloud.cloudKey === "fw_enabled" ? "pill-sec" : "pill-subnet")))
              : "pill-neutral";
            summaryPills.push(`<span class="color-pill ${cls}" style="${s.enabled ? "" : "opacity:0.65;"}">${shortTag} (${enabledCount})${s.enabled ? "" : " · Paused"}</span>`);
          });
        });

        const statusBadge = activeCount === totalCount
          ? `<span class="status-pill status-enabled">Enabled (${activeCount}/${totalCount})</span>`
          : (activeCount > 0
            ? `<span class="status-pill status-warning">Partial (${activeCount}/${totalCount})</span>`
            : `<span class="status-pill status-disabled">Paused (0/${totalCount})</span>`);

        const childRuleRows = grp.items.map(s => {
          const r = s.rules || {};
          const subTargetKey = `sub:${s.id}`;
          const isSubTesting = notifTestingTargetKey === subTargetKey;
          const activeCloud = NOTIF_CLOUD_CATALOG.find(c => r[c.cloudKey] !== false) || NOTIF_CLOUD_CATALOG[0];
          const shortTag = activeCloud.cloudKey === "oci_enabled"
            ? "OCI"
            : (activeCloud.cloudKey === "aws_enabled" ? "AWS" : (activeCloud.cloudKey === "fw_enabled" ? "Firewalls" : "SNMP"));
          const cloudCls = activeCloud.cloudKey === "oci_enabled"
            ? "pill-vcn"
            : (activeCloud.cloudKey === "aws_enabled" ? "pill-sec" : (activeCloud.cloudKey === "fw_enabled" ? "pill-sec" : "pill-subnet"));

          return `
            <div class="notif-rcpt-child-cols notif-tbl-child">
              <div style="text-align:center;">
                <span style="width:7px;height:7px;border-radius:50%;display:inline-block;background:${s.enabled ? "#16a34a" : "#94a3b8"};"></span>
              </div>
              <div>
                <span class="color-pill ${cloudCls}" style="font-weight:400;">${escapeHtml(shortTag)}</span>
              </div>
              <div>
                <div style="display:flex;gap:5px;flex-wrap:wrap;">${_buildSubAlertPills(s.rules, s.scope)}</div>
              </div>
              <div>
                <span class="status-pill ${s.enabled ? "status-enabled" : "status-disabled"}">${s.enabled ? "Enabled" : "Paused"}</span>
              </div>
              <div style="white-space:nowrap;">
                <div class="action-group">
                  <button type="button" class="btn-secondary" onclick="sendTestToSub('${escapeAttr(s.recipient_email)}', '${escapeAttr(s.id)}')" ${!isAuthed || !s.enabled || isSubTesting ? "disabled" : ""}>${isSubTesting ? "Sending..." : "Test Mail"}</button>
                  <button type="button" class="btn-secondary" onclick="toggleNotifSub('${escapeAttr(s.id)}')">${s.enabled ? "Pause" : "Enable"}</button>
                  <button type="button" class="btn-secondary" onclick="openNotifSubModal('${escapeAttr(s.id)}')">Edit</button>
                  <button type="button" class="btn-danger" onclick="deleteNotifSub('${escapeAttr(s.id)}', '${escapeAttr(s.recipient_email)}')">Delete</button>
                </div>
              </div>
            </div>
          `;
        }).join("");

        return `
          <div class="notif-tbl-group ${isOpen ? "expanded" : ""}" data-notif-rcpt="${escapeAttr(grp.key)}">
            <div class="notif-rcpt-cols notif-tbl-parent" onclick="toggleNotifRecipientExpand('${escapeAttr(grp.key)}')">
              <div style="text-align:center;">
                <span class="notif-tbl-chevron">${chevronSvg()}</span>
              </div>
              <div>
                <div style="display:flex;align-items:center;gap:8px;">
                  <span class="color-pill" style="background:rgba(234,67,53,0.12);color:#ea4335;">Gmail</span>
                  <div>
                    <div style="font-size:13px;">${escapeHtml(notifConfig.email || "-")}</div>
                    <div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(notifConfig.sender_name || "N-Monitor Alerts")}</div>
                  </div>
                </div>
              </div>
              <div>
                <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                  <span>${escapeHtml(grp.email)}</span>
                  <span class="color-pill pill-neutral" style="font-size:11px;">${totalCount} Rule${totalCount === 1 ? "" : "s"}</span>
                </div>
                <div style="font-size:11.5px;color:var(--text-muted);" data-rcpt-hint data-cnt="${totalCount}">${totalCount} rule(s) configured — click to ${isOpen ? "collapse" : "expand"} details</div>
              </div>
              <div>
                <div style="display:flex;gap:5px;flex-wrap:wrap;">${summaryPills.join("") || `<span class="color-pill pill-neutral">No active rules</span>`}</div>
              </div>
              <div>${statusBadge}</div>
              <div style="white-space:nowrap;" onclick="event.stopPropagation();">
                <div class="action-group">
                  <button type="button" class="btn-secondary" onclick="sendTestToSub('${escapeAttr(grp.email)}')" ${!isAuthed || activeCount === 0 || isRcptTesting ? "disabled" : ""}>${isRcptTesting ? "Sending..." : "Test Mail"}</button>
                  <button type="button" class="btn-secondary" onclick="toggleNotifRecipientExpand('${escapeAttr(grp.key)}')">Details</button>
                </div>
              </div>
            </div>
            <div class="notif-tbl-collapse">
              <div class="notif-tbl-collapse-inner">${childRuleRows}</div>
            </div>
          </div>
        `;
      }).join("");

  const logRowsHtml = notifLogs.length === 0
    ? `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:16px;">No notification emails dispatched yet.</td></tr>`
    : notifLogs.map((l, idx) => {
        const isOpen = notifExpandedLogRows.has(String(idx));
        const cloudLabel = String(l.cloud || (Array.isArray(l.clouds) ? l.clouds.join(", ") : "") || "").trim() || "-";
        const acctLabel = String(l.account_name || (Array.isArray(l.account_names) ? l.account_names.join(", ") : "") || "").trim() || "-";
        const cloudU = cloudLabel.toUpperCase();
        const cloudPill = cloudU.includes("AWS")
          ? "pill-sec"
          : (cloudU.includes("OCI") ? "pill-nsg" : (cloudU.includes("FIREWALL") ? "pill-sec" : (cloudU.includes("SNMP") ? "pill-subnet" : "pill-neutral")));
        const actBadge = String(l.action_badge || "").toUpperCase();
        const actPill = ["CREATED", "ADDED", "ONBOARDED", "RECREATED", "RECOVERED", "STARTED", "NEW_FOUND", "NEW FOUND"].includes(actBadge)
          ? "status-enabled"
          : (["DELETED", "REMOVED", "TERMINATED", "DOWN", "UNREACHABLE", "UNAVAILABLE", "STOPPED", "ERROR", "THREAT_HIT", "SECURITY_FLAG", "IF_DOWN", "HA_SPLIT", "CRITICAL", "NODE_UNHEALTHY", "BGP_DOWN", "HIGH_STORAGE", "HIGH_CPU", "HIGH_MEM"].includes(actBadge) ? "status-error" : "status-warning");
        const gDetails = Array.isArray(l.grouped_details) ? l.grouped_details.filter(Boolean) : [];
        const chgSummary = String(l.change_summary || "").trim() || "-";
        const chgParts = chgSummary.split(/\s*;\s*/).filter(Boolean);
        const shortPreview = chgParts[0] ? (chgParts[0].length > 68 ? `${chgParts[0].slice(0, 65)}...` : chgParts[0]) + (chgParts.length > 1 ? ` (+${chgParts.length - 1} more)` : "") : "-";
        const chgHtml = chgParts.length > 1
          ? chgParts.map(p => `<div class="notif-change-item">• ${escapeHtml(p)}</div>`).join("")
          : `<div class="notif-change-item">${escapeHtml(chgSummary)}</div>`;
        const bundledPillsHtml = gDetails.length > 0
          ? `<div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:6px;">${gDetails.map(d => `<span class="color-pill pill-neutral" style="font-size:11px;padding:1px 7px;">${escapeHtml(d)}</span>`).join("")}</div>`
          : "";
        const rcpts = Array.isArray(l.recipients) ? l.recipients.filter(Boolean).join(", ") : "";
        const isSent = String(l.status || "").toLowerCase() === "sent";
        const statusText = isSent
          ? (rcpts ? `Delivered to ${rcpts}` : (String(l.message || "").replace(/^Notification sent to\s+/i, "Delivered to ") || "Delivered"))
          : (rcpts ? `Failed to ${rcpts}${l.message ? ` (${l.message})` : ""}` : `Failed${l.message ? ` (${l.message})` : ""}`);
        const detailRow = isOpen ? `
          <tr style="background:var(--bg-subtle);">
            <td colspan="6" style="padding:10px 14px;border-top:1px solid var(--border-color);font-weight:400;">
              <div style="display:flex;flex-direction:column;gap:6px;">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                  ${actBadge ? `<span class="status-pill ${actPill}">${escapeHtml(actBadge)}</span>` : ""}
                  <span style="font-size:13px;color:var(--text-primary);">${escapeHtml(l.subject || "-")}</span>
                  ${l.rule_name ? `<span class="color-pill pill-vcn" style="font-size:11.5px;">Rule: ${escapeHtml(l.rule_name)}</span>` : ""}
                  ${l.events_count ? `<span class="color-pill pill-neutral" style="font-size:11.5px;">${l.events_count} Event(s)</span>` : ""}
                </div>
                <div style="padding:8px 10px;border-radius:6px;background:var(--bg-surface);border:1px solid var(--border-color);font-size:13px;color:var(--text-primary);">
                  ${chgHtml}${bundledPillsHtml}
                </div>
                <div style="font-size:12.5px;color:var(--text-muted);display:flex;gap:14px;flex-wrap:wrap;">
                  <span>Recipient: ${escapeHtml(rcpts || "-")}</span>
                  <span>Status: ${escapeHtml(statusText)}</span>
                </div>
              </div>
            </td>
          </tr>
        ` : "";
        return `
        <tr style="cursor:pointer;" onclick="toggleNotifAuditRow(${idx})">
          <td style="white-space:nowrap;">
            <span style="display:inline-flex;align-items:center;gap:6px;">
              <span style="font-size:11px;color:var(--text-muted);transition:transform 0.2s;display:inline-block;${isOpen ? "transform:rotate(90deg);" : ""}">▶</span>
              <span>${escapeHtml(formatUtc(l.timestamp))}</span>
            </span>
          </td>
          <td><span class="color-pill notif-cloud-pill ${cloudPill}">${escapeHtml(cloudLabel)}</span></td>
          <td><span class="notif-acct-name">${escapeHtml(acctLabel)}</span></td>
          <td style="max-width:340px;">
            <div style="display:flex;align-items:center;gap:6px;">
              ${actBadge ? `<span class="status-pill ${actPill} notif-change-badge" style="flex-shrink:0;">${escapeHtml(actBadge)}</span>` : ""}
              <span style="font-size:13px;color:var(--text-primary);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(shortPreview)}</span>
            </div>
          </td>
          <td style="font-weight:400;color:var(--text-primary);max-width:260px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(l.subject || "-")}</td>
          <td><span class="status-pill ${isSent ? "status-enabled" : "status-error"}" style="font-weight:400;font-size:12.5px;" title="${escapeAttr(l.message || "")}">${escapeHtml(isSent ? "Sent" : "Failed")}</span></td>
        </tr>
        ${detailRow}
      `;
      }).join("");

  return `
    <div class="${stageClass} line-stack">
      ${settingsTabsHtml}
      ${errHtml}
      ${okHtml}

      <!-- Email Provider Cards: Gmail (Active) & Outlook (Coming Soon) -->
      <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(300px, 1fr));gap:14px;">
        <div class="cloud-card clickable" onclick="openNotifSenderModal()" style="border-color:${isAuthed ? "#16a34a" : "#ea4335"};">
          <div class="cloud-card-top">
            <div class="cloud-logo-wrap">
              <span class="icon-badge" style="background:rgba(234,67,53,0.14);color:#ea4335;width:36px;height:36px;">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg>
              </span>
              <div>
                <div class="cloud-name">Gmail / Google Workspace</div>
                <div style="font-size:12px;color:var(--text-muted);">smtp.gmail.com · ${escapeHtml(notifConfig.security_mode || "STARTTLS")} :${notifConfig.smtp_port || 587}</div>
              </div>
            </div>
            ${isAuthed
              ? `<span class="status-pill status-enabled">Authenticated</span>`
              : `<span class="badge-active">Click to Authenticate</span>`}
          </div>
          <div class="cloud-sub">
            <span>${isAuthed ? `Sender: ${escapeHtml(notifConfig.email)} (${escapeHtml(notifConfig.sender_name)})` : "Click to authenticate Gmail sender with App Password"}</span>
            <div style="display:flex;gap:6px;" onclick="event.stopPropagation();">
              <button type="button" class="btn-secondary" style="padding:3px 10px;font-size:12px;" onclick="openNotifSenderModal()">${isAuthed ? "Change Auth" : "Authenticate"}</button>
              ${isAuthed ? `<button type="button" class="btn-danger" style="padding:3px 10px;font-size:12px;" onclick="resetNotifSender()">Reset</button>` : ""}
            </div>
          </div>
        </div>

        <div class="cloud-card" style="opacity:0.78;">
          <div class="cloud-card-top">
            <div class="cloud-logo-wrap">
              <span class="icon-badge" style="background:rgba(0,120,212,0.14);color:#0078d4;width:36px;height:36px;">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="5" width="18" height="14" rx="2"/><polyline points="3 7 12 13 21 7"/></svg>
              </span>
              <div>
                <div class="cloud-name">Outlook / Microsoft 365</div>
                <div style="font-size:12px;color:var(--text-muted);">smtp.office365.com · STARTTLS :587</div>
              </div>
            </div>
          </div>
          <div class="cloud-sub">
            <span>Microsoft Exchange / Office 365</span>
            <span class="badge-soon">Coming Soon</span>
          </div>
        </div>
      </div>

      <!-- Configured Sender & Per-Email Notification Rules -->
      <div class="line-section">
        <div class="line-section-head" style="flex-wrap:wrap;gap:10px;">
          <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
            <span style="color:var(--vcn-accent);">Configured Email Notifications (${rcptGroups.length} Recipient${rcptGroups.length === 1 ? "" : "s"} · ${subs.length} Rule${subs.length === 1 ? "" : "s"})</span>
            ${isAuthed
              ? `<span class="color-pill pill-vcn">Sender: ${escapeHtml(notifConfig.email)}</span>`
              : `<span class="color-pill pill-neutral">Sender Not Authenticated</span>`}
          </div>
          <button type="button" class="btn-primary" onclick="openNotifSubModal('')" ${!isAuthed ? "disabled title='Authenticate Gmail sender first'" : ""}>
            + Add Notification Email
          </button>
        </div>
        <div class="notif-tbl-wrap" style="overflow-x:auto;">
          <div style="min-width:1010px;">
            <div class="notif-rcpt-cols notif-tbl-head">
              <div></div>
              <div>Configured Sender</div>
              <div>Recipient Email</div>
              <div>Subscribed Alerts &amp; Services</div>
              <div>Status</div>
              <div>Actions</div>
            </div>
            <div>${subsRowsHtml}</div>
          </div>
        </div>
      </div>

      <!-- Real Notification Delivery Log -->
      <div class="line-section" id="notifAuditLogWrap">
        <div class="line-section-head">
          <span style="color:var(--subnet-accent);">Notification Delivery Audit Log (${notifLogs.length})</span>
          <div style="display:flex;align-items:center;gap:8px;">
            <button type="button" class="btn-secondary" style="padding:3px 10px;font-size:12.5px;" onclick="expandAllNotifAuditRows()" ${notifLogs.length === 0 ? "disabled" : ""}>Expand All</button>
            <button type="button" class="btn-secondary" style="padding:3px 10px;font-size:12.5px;" onclick="collapseAllNotifAuditRows()" ${notifLogs.length === 0 ? "disabled" : ""}>Collapse All</button>
            <button type="button" id="notifAuditRefreshBtn" class="btn-secondary" style="padding:3px 10px;font-size:12.5px;display:inline-flex;align-items:center;gap:5px;" onclick="refreshNotifAuditLog()">Refresh</button>
            <button type="button" class="btn-danger" style="padding:3px 10px;font-size:12.5px;" onclick="clearNotifAuditLog()" ${notifLogs.length === 0 ? "disabled" : ""}>Clear History</button>
          </div>
        </div>
        <div class="table-wrap">
          <table class="notif-audit-table">
            <thead><tr><th>Time</th><th>Cloud / Source</th><th>Cloud Account / Tenancy</th><th>Event Action &amp; Before → After</th><th>Subject</th><th>Status</th></tr></thead>
            <tbody>${logRowsHtml}</tbody>
          </table>
        </div>
      </div>
    </div>
  `;
}
