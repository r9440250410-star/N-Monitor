// Extracted OCI UI module: oci_security.js
    // ==================== OCI SECURITY MODULE (NATIVE FIREWALL & WAF) ====================
    function setSecTab(tabId) {
      if (activeSecTab === tabId) return;
      activeSecTab = tabId;
      sessionStorage.setItem("nmon_sec_tab", tabId);
      secCompartmentFilter = "ALL";
      secStateFilter = "ALL";
      renderSecurityControlsAndBody(true);
    }

    function setSecIdentitySubTab(subTabId) {
      secIdentitySubTab = subTabId;
      sessionStorage.setItem("nmon_sec_id_subtab", subTabId);
      secCompartmentFilter = "ALL";
      secStateFilter = "ALL";
      renderSecurityControlsAndBody(true);
    }

    function toggleSecItem(key) {
      const isOpen = expandedSecItems.has(key);
      if (isOpen) expandedSecItems.delete(key);
      else expandedSecItems.add(key);
      const card = Array.from(document.querySelectorAll(".sec-item-card")).find(el => el.getAttribute("data-sec-item") === key);
      if (card) { card.classList.toggle("expanded", !isOpen); return; }
      renderSecurityBodyOnly(false);
    }

    function setSecInnerTab(id, tKey) {
      secInnerTab[id] = tKey;
      renderSecurityBodyOnly(false);
    }

    function expandAllSecurity() {
      document.querySelectorAll(".sec-item-card").forEach(el => { const k = el.getAttribute("data-sec-item"); if (k) expandedSecItems.add(k); });
      renderSecurityBodyOnly(false);
    }

    function collapseAllSecurity() {
      expandedSecItems.clear();
      renderSecurityBodyOnly(false);
    }

    function renderSecurityModule(container, stageClass) {
      const si = securityData.sync_info || {};
      container.innerHTML = `
        <div class="${stageClass}" style="display:flex;flex-direction:column;flex:1;min-height:0;">
          <div class="sync-bar">
            <div class="sync-meta">
              <span class="sync-chip"><span class="dot-indicator" style="background-color:#10b981;"></span>Last Sync: ${escapeHtml(formatUtc(si.last_sync_at))}</span>
            </div>
            <div class="sync-controls" id="secSyncControlsBar"></div>
          </div>
          <div class="net-tabs" id="secTabsBar"></div>
          <div class="tab-toolbar" id="secFilterToolbar"></div>
          <div id="secTabBody" style="flex:1;display:flex;flex-direction:column;"></div>
        </div>
      `;
      renderSecurityControlsAndBody(false);
    }

    function renderSecurityControlsAndBody(animateBody) {
      const summary = securityData.summary || {};
      const controlsEl = document.getElementById("secSyncControlsBar");
      if (controlsEl) {
        const tenOpts = [{ value: "ALL", label: "All Tenancies", color: "#64748b" }, ...ociTenancies.map(t => ({ value: t.id, label: t.tenancy_name || "Tenancy", color: "#c74634" }))];
        const regs = getOciTenancyRegions(secTenancyFilter, [
          ...(securityData.network_firewalls || []),
          ...(securityData.waf_firewalls || []),
          ...(securityData.identity_domains || []),
          ...(securityData.network_sources || []),
          ...(securityData.iam_policies || []),
          ...(securityData.compartments || [])
        ]);
        const regOpts = [{ value: "ALL", label: "All Regions", color: "#64748b" }, ...regs.map(r => ({ value: r, label: r, color: "#0ea5e9" }))];
        controlsEl.innerHTML = `
          ${buildGraphicDropdown("secTen", "sec_tenancy", secTenancyFilter, tenOpts, "#c74634")}
          ${secTenancyFilter !== "ALL" ? buildGraphicDropdown("secReg", "sec_region", secRegionFilter, regOpts, "#0ea5e9") : ""}
          <input type="text" class="filter-input" id="secSearchBox" placeholder="Search firewall, policy, domain, compartment..." value="${escapeHtml(secSearchFilter)}" oninput="secSearchFilter=this.value; renderSecurityBodyOnly(false);" />
          <button type="button" class="btn-primary" onclick="syncSecurityNow()" ${isSecSyncing ? "disabled" : ""}>
            ${isSecSyncing ? "Syncing Security..." : "Sync Security"}
          </button>
        `;
      }
      const tabsEl = document.getElementById("secTabsBar");
      if (tabsEl) {
        const idCount = summary.identity_total ?? (
          (securityData.identity_domains || []).length +
          (securityData.network_sources || []).length +
          (securityData.iam_policies || []).length +
          (securityData.compartments || []).length
        );
        const _notDeleted = (x) => !["DELETED", "TERMINATED"].includes(String((x && (x.lifecycle_state || x.state)) || "").toUpperCase());
        const activeWafFws = (securityData.waf_firewalls || []).filter(_notDeleted);
        const attachedPolIds = new Set(activeWafFws.map(w => (w.policy || {}).id).filter(Boolean));
        const unattachedWafPols = (securityData.waf_policies || [])
          .filter(p => p.id && !attachedPolIds.has(p.id) && _notDeleted(p))
          .map(p => ({ ...p, load_balancer_id: "", load_balancer_name: "Not Attached", lb_logs: [], network_address_lists: [] }));
        const allWafItems = [...activeWafFws, ...unattachedWafPols];
        const cntMap = {
          nfw: (securityData.network_firewalls || []).filter(_notDeleted).length,
          waf: allWafItems.length,
          identity: idCount
        };
        tabsEl.innerHTML = SECURITY_TABS.map(tab => `
          <button type="button" class="net-tab ${activeSecTab === tab.id ? "active" : ""}" onclick="setSecTab('${tab.id}')">
            ${tabIconSvg(tab.id)}<span>${escapeHtml(tab.label)}</span><span class="tab-count">${cntMap[tab.id] || 0}</span>
          </button>
        `).join("");
      }
      const toolbarEl = document.getElementById("secFilterToolbar");
      if (toolbarEl) {
        const list = activeSecTab === "nfw"
          ? (securityData.network_firewalls || [])
          : (activeSecTab === "waf"
            ? (securityData.waf_firewalls || [])
            : [
                ...(securityData.identity_domains || []),
                ...(securityData.network_sources || []),
                ...(securityData.iam_policies || []),
                ...(securityData.compartments || [])
              ]);
        const comps = ["ALL", ...Array.from(new Set(list.map(x => x.compartment_name).filter(Boolean))).sort()];
        const states = ["ALL", ...Array.from(new Set(list.map(x => x.lifecycle_state).filter(Boolean))).sort()];
        toolbarEl.innerHTML = `
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            ${comps.length > 1 ? buildGraphicDropdown("secComp", "sec_comp", secCompartmentFilter, comps.map(c => ({ value: c, label: c === "ALL" ? "All Compartments" : c, color: "var(--comp-accent)" })), "var(--comp-accent)") : ""}
            ${states.length > 1 ? buildGraphicDropdown("secState", "sec_state", secStateFilter, states.map(s => ({ value: s, label: s === "ALL" ? "All States" : s, color: "#16a34a" })), "#16a34a") : ""}
          </div>
          <div style="display:flex;align-items:center;gap:6px;">
            <button type="button" class="btn-secondary" onclick="expandAllSecurity()">Expand All</button>
            <button type="button" class="btn-secondary" onclick="collapseAllSecurity()">Collapse All</button>
          </div>
        `;
      }
      renderSecurityBodyOnly(animateBody);
    }

    function renderSecurityBodyOnly(animate = false) {
      const target = document.getElementById("secTabBody");
      if (!target) return;
      const animClass = animate ? "animate-stage" : "";
      const q = secSearchFilter.trim().toLowerCase();
      const filterSec = (arr) => (arr || []).filter(x => {
        if (["DELETED", "TERMINATED"].includes(String((x && (x.lifecycle_state || x.state)) || "").toUpperCase())) return false;
        if (secTenancyFilter !== "ALL" && x.tenancy_id !== secTenancyFilter) return false;
        const xReg = x.region || x.home_region;
        if (secRegionFilter !== "ALL" && xReg !== secRegionFilter) return false;
        if (secCompartmentFilter !== "ALL" && x.compartment_name !== secCompartmentFilter) return false;
        if (secStateFilter !== "ALL" && x.lifecycle_state !== secStateFilter) return false;
        if (!q) return true;
        const hay = [
          x.display_name, x.name, x.description, x.ipv4_address, x.load_balancer_name,
          (x.policy || {}).display_name, x.compartment_name, x.url, x.home_region,
          x.type, x.license_type, x.parent_compartment_name,
          ...(x.statements || []), ...(x.public_source_list || [])
        ].filter(Boolean).join(" ").toLowerCase();
        return hay.includes(q);
      });

      if (activeSecTab === "nfw") {
        const items = filterSec(securityData.network_firewalls);
        if (!items.length) {
          target.innerHTML = `<div class="empty-state ${animClass}">No OCI Native Network Firewalls found. Sync your tenancy from Settings → Accounts.</div>`;
          return;
        }
        target.innerHTML = `<div class="${animClass} vcn-group-list" style="gap:11px;">${items.map(fw => {
          const key = `nfw::${fw.id}`;
          const isOpen = expandedSecItems.has(key);
          const curTab = secInnerTab[fw.id] || "details";
          const pol = fw.policy || {};
          const sRules = pol.security_rules || [];
          const nRules = pol.nat_rules || [];
          const dRules = pol.decryption_rules || [];
          const aLists = pol.address_lists || [];
          const svLists = pol.service_lists || [];
          const uLists = pol.url_lists || [];
          const sTabBtn = (tId, label, cnt = null) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setSecInnerTab('${escapeAttr(fw.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span>${cnt !== null ? `<span class="tab-count">${cnt}</span>` : ""}</button>`;
          let pHtml = "";
          if (curTab === "details") {
            pHtml = `<div class="table-wrap"><table><thead><tr><th>Firewall Name</th><th>OCID</th><th>Policy</th><th>Subnet</th><th>IPv4</th><th>IPv6</th><th>Shape</th><th>AD</th><th>Private NAT</th><th>NSGs</th><th>Created</th><th>State</th></tr></thead><tbody><tr><td>${escapeHtml(fw.display_name)}</td><td>${formatOcidCopy(fw.id)}</td><td><span class="color-pill pill-rt">${escapeHtml(pol.display_name || "-")}</span></td><td><span class="color-pill pill-subnet">${escapeHtml(fw.subnet_name)}</span></td><td>${escapeHtml(fw.ipv4_address)}</td><td>${escapeHtml(fw.ipv6_address)}</td><td>${escapeHtml(fw.shape)}</td><td>${escapeHtml(fw.availability_domain)}</td><td>${fw.must_enable_private_nat ? "Enabled" : "Disabled"}</td><td>${(fw.nsg_names || []).map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") || "None"}</td><td>${escapeHtml(formatUtc(fw.time_created))}</td><td>${statePillHtml(fw.lifecycle_state)}</td></tr></tbody></table></div>`;
          } else if (curTab === "sec_rules") {
            pHtml = sRules.length === 0 ? `<div class="empty-state" style="padding:14px;">No Security Rules in policy.</div>` : `<div class="table-wrap"><table><thead><tr><th>Rule Name</th><th>Action</th><th>Inspection</th><th>Sources</th><th>Destinations</th><th>Services</th><th>URLs</th></tr></thead><tbody>${sRules.map(r => `<tr><td>${escapeHtml(r.name)}</td><td><span class="color-pill pill-vcn">${escapeHtml(r.action)}</span></td><td>${escapeHtml(r.inspection)}</td><td>${(r.source_addresses || []).map(escapeHtml).join(", ") || "Any"}</td><td>${(r.destination_addresses || []).map(escapeHtml).join(", ") || "Any"}</td><td>${(r.services || []).map(escapeHtml).join(", ") || "Any"}</td><td>${(r.urls || []).map(escapeHtml).join(", ") || "Any"}</td></tr>`).join("")}</tbody></table></div>`;
          } else if (curTab === "nat_dec") {
            pHtml = `<div style="display:flex;flex-direction:column;gap:12px;"><div class="line-section"><div class="line-section-head"><span>NAT Rules (${nRules.length})</span></div>${nRules.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Type</th><th>Action</th><th>Description</th></tr></thead><tbody>${nRules.map(r => `<tr><td>${escapeHtml(r.name)}</td><td>${escapeHtml(r.type)}</td><td>${escapeHtml(r.action)}</td><td>${escapeHtml(r.description || "-")}</td></tr>`).join("")}</tbody></table></div>` : `<div class="empty-state" style="padding:12px;">No NAT rules.</div>`}</div><div class="line-section"><div class="line-section-head"><span>Decryption Rules (${dRules.length})</span></div>${dRules.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Action</th><th>Decryption Profile</th><th>Secret</th></tr></thead><tbody>${dRules.map(r => `<tr><td>${escapeHtml(r.name)}</td><td>${escapeHtml(r.action)}</td><td>${escapeHtml(r.decryption_profile)}</td><td>${escapeHtml(r.secret)}</td></tr>`).join("")}</tbody></table></div>` : `<div class="empty-state" style="padding:12px;">No Decryption rules.</div>`}</div></div>`;
          } else if (curTab === "lists") {
            pHtml = `<div class="table-wrap"><table><thead><tr><th>List Type</th><th>Name</th><th>Count</th></tr></thead><tbody>${aLists.map(x => `<tr><td>Address List (${escapeHtml(x.type)})</td><td>${escapeHtml(x.name)}</td><td>${x.total_addresses}</td></tr>`).join("")}${svLists.map(x => `<tr><td>Service List</td><td>${escapeHtml(x.name)}</td><td>${x.total_services}</td></tr>`).join("")}${uLists.map(x => `<tr><td>URL List</td><td>${escapeHtml(x.name)}</td><td>${x.total_urls}</td></tr>`).join("")}${(!aLists.length && !svLists.length && !uLists.length) ? `<tr><td colspan="3">No address/service/URL lists configured.</td></tr>` : ""}</tbody></table></div>`;
          } else {
            const ft = Object.entries(fw.freeform_tags || {});
            const dt = Object.entries(fw.defined_tags || {});
            pHtml = (!ft.length && !dt.length) ? `<div class="empty-state" style="padding:14px;">No tags attached.</div>` : `<div class="table-wrap"><table><thead><tr><th>Namespace / Type</th><th>Key</th><th>Value</th></tr></thead><tbody>${ft.map(([k, v]) => `<tr><td>Freeform</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`).join("")}${dt.flatMap(([ns, obj]) => Object.entries(obj || {}).map(([k, v]) => `<tr><td>${escapeHtml(ns)}</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`)).join("")}</tbody></table></div>`;
          }
          return `
            <div class="vcn-group-card sec-item-card ${isOpen ? "expanded" : ""}" data-sec-item="${escapeAttr(key)}">
              <button type="button" class="vcn-group-header" onclick="toggleSecItem('${escapeAttr(key)}')">
                <div class="vcn-group-left">${chevronSvg()}${ociMonDotHtml(fw.id, fw.display_name, "Network Firewall")}<span class="vcn-group-title">${escapeHtml(fw.display_name)}</span><span class="color-pill pill-rt">Policy: ${escapeHtml(pol.display_name || "-")}</span></div>
                <div class="vcn-group-right"><span class="color-pill pill-subnet">${escapeHtml(fw.subnet_name)}</span><span class="color-pill pill-neutral">${escapeHtml(fw.ipv4_address)}</span>${fw.compartment_name && fw.compartment_name !== "-" ? `<span class="color-pill pill-comp">${escapeHtml(fw.compartment_name)}</span>` : ""}${fw.region && fw.region !== "-" ? `<span class="color-pill pill-neutral">${escapeHtml(fw.region)}</span>` : ""}${statePillHtml(fw.lifecycle_state)}</div>
              </button>
              <div class="vcn-group-body">
                <div class="inner-tabs" style="margin-bottom:12px;">${sTabBtn("details", "Details")}${sTabBtn("sec_rules", "Security Rules", sRules.length)}${sTabBtn("nat_dec", "NAT & Decryption", nRules.length + dRules.length)}${sTabBtn("lists", "Address / Service / URL Lists", aLists.length + svLists.length + uLists.length)}${sTabBtn("tags", "Tags")}</div>
                <div class="tab-panel-smooth">${pHtml}</div>
              </div>
            </div>`;
        }).join("")}</div>`;
      } else if (activeSecTab === "waf") {
        const formatTitleCase = (val) => {
          const s = String(val || "").trim();
          if (!s || s === "-") return s || "-";
          return s
            .replace(/_/g, " ")
            .toLowerCase()
            .replace(/(^|\s)\S/g, (c) => c.toUpperCase());
        };
        const items = filterSec([
          ...(securityData.waf_firewalls || []),
          ...(securityData.waf_policies || [])
            .filter(p => p.id && !(securityData.waf_firewalls || []).some(w => (w.policy || {}).id === p.id) && String(p.lifecycle_state || "").toUpperCase() !== "DELETED")
            .map(p => ({ ...p, load_balancer_id: "", load_balancer_name: "Not Attached", lb_logs: [], network_address_lists: [] }))
        ]);
        if (!items.length) {
          target.innerHTML = `<div class="empty-state ${animClass}">No OCI Web Application Firewalls (WAF) found. Click <strong>Sync Security</strong> or check your tenancy in Settings → Accounts.</div>`;
          return;
        }
        target.innerHTML = `<div class="${animClass} vcn-group-list" style="gap:11px;">${items.map(w => {
          const key = `waf::${w.id}`;
          const isOpen = expandedSecItems.has(key);
          const curTab = secInnerTab[w.id] || "details";
          const pol = w.policy || {};
          const acRules = pol.access_control_rules || [];
          const respAcRules = pol.response_access_control_rules || [];
          const rlRules = pol.rate_limiting_rules || [];
          const prRules = pol.protection_rules || [];
          const respPrRules = pol.response_protection_rules || [];
          const acts = pol.actions || [];
          const nals = w.network_address_lists || [];
          const fwCount = w.load_balancer_id ? 1 : 0;
          const wTabBtn = (tId, label, cnt = null) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setSecInnerTab('${escapeAttr(w.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span>${cnt !== null ? `<span class="tab-count">${cnt}</span>` : ""}</button>`;
          const renderCapsHtml = (caps) => {
            if (!caps || !caps.length) return "";
            return `<details class="fw-subcard" style="margin-top:6px;padding:8px 10px;"><summary style="cursor:pointer;font-size:14px;color:var(--text-muted);">Protection Capabilities (${caps.length})</summary><div class="table-wrap" style="margin-top:6px;"><table><thead><tr><th>Capability Name</th><th>Key</th><th>Version</th><th>Tags</th><th>Threshold</th><th>Exclusions</th><th>Action</th></tr></thead><tbody>${caps.map(pc => `<tr><td>${escapeHtml(pc.display_name || pc.key)}</td><td><code>${escapeHtml(pc.key)}</code></td><td>${escapeHtml(String(pc.version))}</td><td>${(pc.group_tags || []).map(gt => `<span class="color-pill pill-neutral" style="margin-right:3px;">${escapeHtml(gt)}</span>`).join("") || "-"}</td><td>${pc.collaborative_action_threshold ?? "-"}</td><td>${escapeHtml(pc.exclusions || "-")}</td><td>${pc.action_name ? `<span class="color-pill pill-nsg">${escapeHtml(pc.action_name)}</span>` : "-"}</td></tr>`).join("")}</tbody></table></div></details>`;
          };
          let pHtml = "";
          if (curTab === "details") {
            pHtml = `<div class="table-wrap"><table><thead><tr><th>WAF Name</th><th>OCID</th><th>Compartment</th><th>Total Attached Load Balancers</th></tr></thead><tbody><tr><td>${escapeHtml(w.display_name)}</td><td>${formatOcidCopy(w.id)}</td><td><span class="color-pill pill-comp">${escapeHtml(w.compartment_name)}</span></td><td><span class="color-pill pill-vcn">${fwCount}</span></td></tr></tbody></table></div>`;
          } else if (curTab === "firewalls") {
            const lbLogs = w.lb_logs || [];
            const logRows = lbLogs.length ? lbLogs : [{ log_name: "-", log_group: "-", status: "Not Enabled" }];
            pHtml = !w.load_balancer_id
              ? `<div class="empty-state" style="padding:14px;">No Load Balancer or backend firewall attached.</div>`
              : `<div class="table-wrap"><table><thead><tr><th>Firewall Name</th><th>Enforcement Point</th><th>Enforcement Point Name</th><th>Attachment State</th><th>Log Name</th><th>Log Group</th><th>Status</th></tr></thead><tbody>${logRows.map(lg => `<tr><td>${escapeHtml(w.display_name)}</td><td><span class="color-pill pill-neutral">${escapeHtml(formatTitleCase(w.backend_type || "LOAD_BALANCER"))}</span></td><td><span class="color-pill pill-subnet">${escapeHtml(w.load_balancer_name)}</span></td><td>${statePillHtml(w.lifecycle_state)}</td><td>${escapeHtml(lg.log_name)}</td><td>${lg.log_group && lg.log_group !== "-" ? `<span class="color-pill pill-comp">${escapeHtml(lg.log_group)}</span>` : "-"}</td><td><span class="status-pill ${lg.status === "Enabled" ? "status-enabled" : "status-disabled"}">${escapeHtml(lg.status)}</span></td></tr>`).join("")}</tbody></table></div>`;
          } else if (curTab === "access") {
            pHtml = `
              <div style="display:flex;flex-direction:column;gap:10px;">
                <details class="fw-subcard" style="padding:10px 12px;">
                  <summary style="cursor:pointer;font-size:15.5px;color:var(--vcn-accent);">Request Access Control (${acRules.length})</summary>
                  <div style="margin-top:8px;">
                    ${acRules.length === 0 ? `<div class="empty-state" style="padding:12px;">No Request Access Control rules configured.</div>` : `<div class="table-wrap"><table><thead><tr><th>Rule Name</th><th>Type</th><th>Condition</th><th>Action</th></tr></thead><tbody>${acRules.map(r => `<tr><td>${escapeHtml(r.name)}</td><td><span class="color-pill pill-neutral">${escapeHtml(formatTitleCase(r.type))}</span></td><td><code>${escapeHtml(r.condition || "-")}</code></td><td><span class="color-pill pill-vcn">${escapeHtml(r.action_name)}</span></td></tr>`).join("")}</tbody></table></div>`}
                  </div>
                </details>
                <details class="fw-subcard" style="padding:10px 12px;">
                  <summary style="cursor:pointer;font-size:15.5px;color:var(--sec-accent);">Response Access Control (${respAcRules.length})</summary>
                  <div style="margin-top:8px;">
                    ${respAcRules.length === 0 ? `<div class="empty-state" style="padding:12px;">No Response Access Control rules configured.</div>` : `<div class="table-wrap"><table><thead><tr><th>Rule Name</th><th>Type</th><th>Condition</th><th>Action</th></tr></thead><tbody>${respAcRules.map(r => `<tr><td>${escapeHtml(r.name)}</td><td><span class="color-pill pill-neutral">${escapeHtml(formatTitleCase(r.type))}</span></td><td><code>${escapeHtml(r.condition || "-")}</code></td><td><span class="color-pill pill-sec">${escapeHtml(r.action_name)}</span></td></tr>`).join("")}</tbody></table></div>`}
                  </div>
                </details>
              </div>`;
          } else if (curTab === "rate") {
            pHtml = rlRules.length === 0 ? `<div class="empty-state" style="padding:14px;">No Rate Limiting rules configured.</div>` : `<div class="table-wrap"><table><thead><tr><th>Rule Name</th><th>Limits</th><th>Condition</th><th>Action Name</th></tr></thead><tbody>${rlRules.map(r => `<tr><td>${escapeHtml(r.name)}</td><td><span class="color-pill pill-subnet">${(r.configurations || []).map(escapeHtml).join(", ") || "-"}</span></td><td><code>${escapeHtml(r.condition || "-")}</code></td><td><span class="color-pill pill-rt">${escapeHtml(r.action_name || "-")}</span></td></tr>`).join("")}</tbody></table></div>`;
          } else if (curTab === "protection") {
            pHtml = `
              <div style="display:flex;flex-direction:column;gap:10px;">
                <details class="fw-subcard" style="padding:10px 12px;">
                  <summary style="cursor:pointer;font-size:15.5px;color:var(--nsg-accent);">Request Protection Rules (${prRules.length})</summary>
                  <div style="margin-top:8px;">
                    ${prRules.length === 0 ? `<div class="empty-state" style="padding:12px;">No Request Protection rules configured.</div>` : prRules.map(r => `
                      <div style="margin-bottom:8px;">
                        <div class="table-wrap"><table><thead><tr><th>Rule Name</th><th>Protection Capabilities</th><th>Body Inspection</th><th>Default Action Name</th></tr></thead><tbody><tr><td>${escapeHtml(r.name)}</td><td><span class="color-pill pill-vcn">${r.protection_capabilities_count}</span></td><td><span class="status-pill ${r.is_body_inspection_enabled ? "status-enabled" : "status-disabled"}">${r.is_body_inspection_enabled ? "Enabled" : "Disabled"}</span></td><td><span class="color-pill pill-nsg">${escapeHtml(r.action_name || "-")}</span></td></tr></tbody></table></div>
                        ${renderCapsHtml(r.protection_capabilities)}
                      </div>
                    `).join("")}
                  </div>
                </details>
                <details class="fw-subcard" style="padding:10px 12px;">
                  <summary style="cursor:pointer;font-size:15.5px;color:var(--rt-accent);">Response Protection Rules (${respPrRules.length})</summary>
                  <div style="margin-top:8px;">
                    ${respPrRules.length === 0 ? `<div class="empty-state" style="padding:12px;">No Response Protection rules configured.</div>` : respPrRules.map(r => `
                      <div style="margin-bottom:8px;">
                        <div class="table-wrap"><table><thead><tr><th>Rule Name</th><th>Protection Capabilities</th><th>Body Inspection</th><th>Default Action Name</th></tr></thead><tbody><tr><td>${escapeHtml(r.name)}</td><td><span class="color-pill pill-vcn">${r.protection_capabilities_count}</span></td><td><span class="status-pill ${r.is_body_inspection_enabled ? "status-enabled" : "status-disabled"}">${r.is_body_inspection_enabled ? "Enabled" : "Disabled"}</span></td><td><span class="color-pill pill-rt">${escapeHtml(r.action_name || "-")}</span></td></tr></tbody></table></div>
                        ${renderCapsHtml(r.protection_capabilities)}
                      </div>
                    `).join("")}
                  </div>
                </details>
              </div>`;
          } else if (curTab === "actions") {
            const getRuleUsageHtml = (actName) => {
              const items = [];
              if (pol.default_access_action === actName) items.push({ mod: "Default Access", cls: "pill-vcn", val: "Policy Default" });
              acRules.forEach(r => { if (r.action_name === actName) items.push({ mod: "Access Control", cls: "pill-subnet", val: r.name }); });
              respAcRules.forEach(r => { if (r.action_name === actName) items.push({ mod: "Response Access", cls: "pill-sec", val: r.name }); });
              rlRules.forEach(r => { if (r.action_name === actName) items.push({ mod: "Rate Limiting", cls: "pill-rt", val: r.name }); });
              prRules.forEach(r => { if (r.action_name === actName) items.push({ mod: "Protection", cls: "pill-nsg", val: r.name }); });
              respPrRules.forEach(r => { if (r.action_name === actName) items.push({ mod: "Response Protection", cls: "pill-comp", val: r.name }); });
              if (!items.length) return `<span class="color-pill pill-neutral">Unused</span>`;
              return `<div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;">${items.map(it => `<span style="display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:6px;background:var(--bg-subtle);border:1px solid var(--border-color);font-size:15.5px;"><span class="color-pill ${it.cls}" style="font-size:14.5px;padding:2px 9px;">${escapeHtml(it.mod)}</span><span style="color:var(--text-primary);font-size:15.5px;">${escapeHtml(it.val)}</span></span>`).join("")}</div>`;
            };
            pHtml = `
              <div style="display:flex;flex-direction:column;gap:10px;">
                <details class="fw-subcard" style="padding:10px 12px;">
                  <summary style="cursor:pointer;font-size:15.5px;color:var(--gw-accent);">Policy Actions (${acts.length})</summary>
                  <div style="margin-top:8px;">
                    ${acts.length === 0 ? `<div class="empty-state" style="padding:12px;">No Policy Actions configured.</div>` : `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Rule Usage</th><th>Action Type</th></tr></thead><tbody>${acts.map(a => `<tr><td>${escapeHtml(a.name)}</td><td>${getRuleUsageHtml(a.name)}</td><td><span class="color-pill pill-gw">${escapeHtml(formatTitleCase(a.type))}</span></td></tr>`).join("")}</tbody></table></div>`}
                  </div>
                </details>
                <details class="fw-subcard" style="padding:10px 12px;">
                  <summary style="cursor:pointer;font-size:15.5px;color:var(--subnet-accent);">Network Address Lists (${nals.length})</summary>
                  <div style="margin-top:8px;">
                    ${nals.length === 0 ? `<div class="empty-state" style="padding:12px;">No Network Address Lists configured in this compartment.</div>` : `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Type</th><th>Addresses</th><th>State</th></tr></thead><tbody>${nals.map(n => `<tr><td>${escapeHtml(n.display_name)}</td><td><span class="color-pill pill-neutral">${escapeHtml(formatTitleCase(n.type))}</span></td><td>${escapeHtml([...(n.addresses || []), ...(n.vcn_addresses || [])].join(", ") || "-")}</td><td>${statePillHtml(n.lifecycle_state)}</td></tr>`).join("")}</tbody></table></div>`}
                  </div>
                </details>
              </div>`;
          } else {
            const ft = Object.entries(w.freeform_tags || {});
            const dt = Object.entries(w.defined_tags || {});
            pHtml = (!ft.length && !dt.length) ? `<div class="empty-state" style="padding:14px;">No tags attached.</div>` : `<div class="table-wrap"><table><thead><tr><th>Namespace / Type</th><th>Key</th><th>Value</th></tr></thead><tbody>${ft.map(([k, v]) => `<tr><td>Freeform</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`).join("")}${dt.flatMap(([ns, obj]) => Object.entries(obj || {}).map(([k, v]) => `<tr><td>${escapeHtml(ns)}</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`)).join("")}</tbody></table></div>`;
          }
          return `
            <div class="vcn-group-card sec-item-card ${isOpen ? "expanded" : ""}" data-sec-item="${escapeAttr(key)}">
              <button type="button" class="vcn-group-header" onclick="toggleSecItem('${escapeAttr(key)}')">
                <div class="vcn-group-left">${chevronSvg()}${ociMonDotHtml(w.id, w.display_name, w.load_balancer_id ? "WAF Firewall" : "WAF Policy")}<span class="vcn-group-title">${escapeHtml(w.display_name)}</span><span class="color-pill ${w.load_balancer_id ? "pill-subnet" : "pill-neutral"}">ALB: ${escapeHtml(w.load_balancer_name || "Not Attached")}</span></div>
                <div class="vcn-group-right"><span class="color-pill pill-rt">Policy: ${escapeHtml(pol.display_name || "-")}</span>${w.compartment_name && w.compartment_name !== "-" ? `<span class="color-pill pill-comp">${escapeHtml(w.compartment_name)}</span>` : ""}${w.region && w.region !== "-" ? `<span class="color-pill pill-neutral">${escapeHtml(w.region)}</span>` : ""}${statePillHtml(w.lifecycle_state)}</div>
              </button>
              <div class="vcn-group-body">
                <div class="inner-tabs" style="margin-bottom:12px;">${wTabBtn("details", "Details")}${wTabBtn("firewalls", "Firewalls", fwCount)}${wTabBtn("access", "Access Control", acRules.length + respAcRules.length)}${wTabBtn("rate", "Rate Limiting", rlRules.length)}${wTabBtn("protection", "Protections", prRules.length + respPrRules.length)}${wTabBtn("actions", "Actions", acts.length + nals.length)}${wTabBtn("tags", "Tags")}</div>
                <div class="tab-panel-smooth">${pHtml}</div>
              </div>
            </div>`;
        }).join("")}</div>`;
      } else if (activeSecTab === "identity") {
        const domains = filterSec(securityData.identity_domains);
        const netSources = filterSec(securityData.network_sources);
        const policies = filterSec(securityData.iam_policies);
        const compartments = filterSec(securityData.compartments);

        const renderTagsHtml = (obj) => {
          const ft = Object.entries(obj.freeform_tags || {});
          const dt = Object.entries(obj.defined_tags || {});
          if (!ft.length && !dt.length) return `<div class="empty-state" style="padding:14px;">No tags attached.</div>`;
          return `<div class="table-wrap"><table><thead><tr><th>Namespace / Type</th><th>Key</th><th>Value</th></tr></thead><tbody>${ft.map(([k, v]) => `<tr><td>Freeform</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`).join("")}${dt.flatMap(([ns, o]) => Object.entries(o || {}).map(([k, v]) => `<tr><td>${escapeHtml(ns)}</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`)).join("")}</tbody></table></div>`;
        };

        const subTabsHtml = `
          <div class="inner-tabs" style="margin-bottom:12px;">
            <button type="button" class="inner-tab ${secIdentitySubTab === "domains" ? "active" : ""}" onclick="setSecIdentitySubTab('domains')">${tabIconSvg("domains")}<span>Domains</span><span class="tab-count">${domains.length}</span></button>
            <button type="button" class="inner-tab ${secIdentitySubTab === "network_sources" ? "active" : ""}" onclick="setSecIdentitySubTab('network_sources')">${tabIconSvg("network_sources")}<span>Network Sources</span><span class="tab-count">${netSources.length}</span></button>
            <button type="button" class="inner-tab ${secIdentitySubTab === "policies" ? "active" : ""}" onclick="setSecIdentitySubTab('policies')">${tabIconSvg("policies")}<span>Policies</span><span class="tab-count">${policies.length}</span></button>
            <button type="button" class="inner-tab ${secIdentitySubTab === "compartments" ? "active" : ""}" onclick="setSecIdentitySubTab('compartments')">${tabIconSvg("compartments")}<span>Compartments</span><span class="tab-count">${compartments.length}</span></button>
          </div>
        `;

        let bodyHtml = "";
        if (secIdentitySubTab === "domains") {
          if (!domains.length) {
            bodyHtml = `<div class="empty-state">No OCI Identity Domains found. Sync your tenancy from Settings → Accounts.</div>`;
          } else {
            bodyHtml = `<div class="vcn-group-list" style="gap:11px;">${domains.map(d => {
              const key = `dom::${d.id}`;
              const isOpen = expandedSecItems.has(key);
              const curTab = secInnerTab[d.id] || "details";
              const users = d.users || [];
              const groups = d.groups || [];
              const admins = d.administrators || [];
              const dynGroups = d.dynamic_groups || [];
              const dirInts = d.directory_integrations || [];
              const intApps = d.integrated_apps || [];
              const ociSvcs = d.oracle_cloud_services || [];
              const fedList = d.federation || [];
              const signOnPols = d.sign_on_policies || [];
              const pwdPols = d.password_policies || [];
              const netPerims = d.network_perimeters || [];
              const secCfg = d.security_cfg || {};
              const authCfg = d.auth_cfg || {};
              const setCfg = d.settings_cfg || {};
              const appGws = d.app_gateways || [];
              const dTabBtn = (tId, label, cnt = null) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setSecInnerTab('${escapeAttr(d.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span>${cnt !== null ? `<span class="tab-count">${cnt}</span>` : ""}</button>`;
              let pHtml = "";
              if (curTab === "details") {
                pHtml = `<div class="table-wrap"><table><thead><tr><th>Domain Name</th><th>OCID</th><th>Description</th><th>Domain URL</th><th>Home Region</th><th>Type</th><th>License Type</th><th>Hidden On Login</th><th>Primary Email Required</th><th>Compartment</th><th>Created</th><th>State</th></tr></thead><tbody><tr><td>${escapeHtml(d.display_name)}</td><td>${formatOcidCopy(d.id)}</td><td>${escapeHtml(d.description || "-")}</td><td>${d.url ? `<span class="color-pill pill-subnet" style="word-break:break-all;">${escapeHtml(d.url)}</span>` : "-"}</td><td>${escapeHtml(d.home_region || d.region || "-")}</td><td><span class="color-pill pill-vcn">${escapeHtml(d.type || "-")}</span></td><td><span class="color-pill pill-rt">${escapeHtml(d.license_type || "-")}</span></td><td>${d.is_hidden_on_login ? "Yes" : "No"}</td><td>${d.is_primary_email_required ? "Yes" : "No"}</td><td><span class="color-pill pill-comp">${escapeHtml(d.compartment_name || "-")}</span></td><td>${escapeHtml(formatUtc(d.time_created))}</td><td>${statePillHtml(d.lifecycle_state)}</td></tr></tbody></table></div>`;
              } else if (curTab === "user_mgmt") {
                pHtml = `
                  <div class="vcn-group-list" style="gap:10px;">
                    <div class="line-section inst-card-net">
                      <div class="line-section-head"><span>Users (${users.length})</span></div>
                      ${!users.length ? `<div class="empty-state" style="padding:12px;">No users found in this Identity Domain.</div>` : `<div class="table-wrap"><table><thead><tr><th>Username</th><th>Display Name</th><th>Primary Email</th><th>User Type</th><th>Active</th><th>Federated</th><th>ID</th><th>Created</th></tr></thead><tbody>${users.map(u => `<tr><td>${escapeHtml(u.user_name || "-")}</td><td>${escapeHtml(u.display_name || "-")}</td><td>${escapeHtml(u.email || "-")}</td><td><span class="color-pill pill-neutral">${escapeHtml(u.user_type || "-")}</span></td><td><span class="status-pill ${u.active ? "status-enabled" : "status-disabled"}">${u.active ? "Active" : "Inactive"}</span></td><td>${u.is_federated ? "Yes" : "No"}</td><td>${formatOcidCopy(u.id)}</td><td>${escapeHtml(formatUtc(u.created))}</td></tr>`).join("")}</tbody></table></div>`}
                    </div>
                    <div class="line-section inst-card-net">
                      <div class="line-section-head"><span>Groups (${groups.length})</span></div>
                      ${!groups.length ? `<div class="empty-state" style="padding:12px;">No groups found in this Identity Domain.</div>` : `<div class="table-wrap"><table><thead><tr><th>Group Name</th><th>Description</th><th>Members Count</th><th>Members</th><th>Created</th></tr></thead><tbody>${groups.map(g => {
                        const members = g.members || [];
                        const memPills = members.length ? members.map(m => `<span class="color-pill pill-vcn">${escapeHtml(m.display || "-")} (${escapeHtml(m.type || "-")})</span>`).join(" ") : "-";
                        return `<tr><td>${escapeHtml(g.display_name)}</td><td>${escapeHtml(g.description || "-")}</td><td>${members.length}</td><td style="white-space:normal;">${memPills}</td><td>${escapeHtml(formatUtc(g.created))}</td></tr>`;
                      }).join("")}</tbody></table></div>`}
                    </div>
                  </div>`;
              } else if (curTab === "administrators") {
                pHtml = !admins.length
                  ? `<div class="empty-state" style="padding:14px;">No administrator role data found.</div>`
                  : `<div class="line-section inst-card-net"><div class="line-section-head"><span>Administrator Roles (${admins.length})</span></div><div class="table-wrap"><table><thead><tr><th>Administrator Role</th><th>Assigned</th><th>Assigned Users / Groups</th><th>Description</th></tr></thead><tbody>${admins.map(a => {
                      const grantees = a.grantees || [];
                      const grHtml = grantees.length
                        ? grantees.map(gr => `<span class="color-pill pill-vcn">${escapeHtml(gr.display || "-")} (${escapeHtml(gr.type || "-")})${gr.email && gr.email !== "-" ? ` · ${escapeHtml(gr.email)}` : ""}</span>`).join(" ")
                        : "-";
                      return `<tr><td>${escapeHtml(a.display_name)}</td><td><span class="color-pill ${grantees.length ? "pill-subnet" : "pill-neutral"}">${grantees.length} Assigned</span></td><td style="white-space:normal;">${grHtml}</td><td style="white-space:normal;">${escapeHtml(a.description || "-")}</td></tr>`;
                    }).join("")}</tbody></table></div></div>`;
              } else if (curTab === "dynamic_groups") {
                pHtml = !dynGroups.length
                  ? `<div class="empty-state" style="padding:14px;">No dynamic resource groups found in this Identity Domain.</div>`
                  : `<div class="table-wrap"><table><thead><tr><th>Dynamic Group Name</th><th>Description</th><th>Matching Rule</th><th>ID</th><th>Created</th></tr></thead><tbody>${dynGroups.map(dg => `<tr><td>${escapeHtml(dg.display_name)}</td><td>${escapeHtml(dg.description || "-")}</td><td style="font-family:monospace;white-space:normal;word-break:break-word;">${escapeHtml(dg.matching_rule || "-")}</td><td>${formatOcidCopy(dg.id)}</td><td>${escapeHtml(formatUtc(dg.created))}</td></tr>`).join("")}</tbody></table></div>`;
              } else if (curTab === "dir_integrations") {
                pHtml = !dirInts.length
                  ? `<div class="empty-state" style="padding:14px;">No directory integrations configured in this Identity Domain.</div>`
                  : `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Type</th><th>Issuer</th><th>Active</th><th>Description</th></tr></thead><tbody>${dirInts.map(di => `<tr><td>${escapeHtml(di.name)}</td><td><span class="color-pill pill-vcn">${escapeHtml(di.type)}</span></td><td>${escapeHtml(di.issuer)}</td><td><span class="status-pill ${di.active ? "status-enabled" : "status-disabled"}">${di.active ? "Active" : "Inactive"}</span></td><td>${escapeHtml(di.description || "-")}</td></tr>`).join("")}</tbody></table></div>`;
              } else if (curTab === "integrated_apps") {
                pHtml = !intApps.length
                  ? `<div class="empty-state" style="padding:14px;">No integrated applications found in this Identity Domain.</div>`
                  : `<div class="table-wrap"><table><thead><tr><th>Application Name</th><th>Active</th><th>OAuth Client</th><th>SAML SP</th><th>Show In My Apps</th><th>Description</th><th>ID</th></tr></thead><tbody>${intApps.map(a => `<tr><td>${escapeHtml(a.display_name)}</td><td><span class="status-pill ${a.active ? "status-enabled" : "status-disabled"}">${a.active ? "Active" : "Inactive"}</span></td><td>${a.is_oauth_client ? "Yes" : "No"}</td><td>${a.is_saml_service_provider ? "Yes" : "No"}</td><td>${a.show_in_my_apps ? "Yes" : "No"}</td><td>${escapeHtml(a.description || "-")}</td><td>${formatOcidCopy(a.id)}</td></tr>`).join("")}</tbody></table></div>`;
              } else if (curTab === "oci_services") {
                pHtml = !ociSvcs.length
                  ? `<div class="empty-state" style="padding:14px;">No Oracle Cloud Services found in this Identity Domain.</div>`
                  : `<div class="table-wrap"><table><thead><tr><th>Service Name</th><th>Active</th><th>OAuth Client</th><th>Description</th><th>ID</th></tr></thead><tbody>${ociSvcs.map(a => `<tr><td>${escapeHtml(a.display_name)}</td><td><span class="status-pill ${a.active ? "status-enabled" : "status-disabled"}">${a.active ? "Active" : "Inactive"}</span></td><td>${a.is_oauth_client ? "Yes" : "No"}</td><td>${escapeHtml(a.description || "-")}</td><td>${formatOcidCopy(a.id)}</td></tr>`).join("")}</tbody></table></div>`;
              } else if (curTab === "domain_policies") {
                pHtml = `
                  <div class="vcn-group-list" style="gap:10px;">
                    <div class="line-section inst-card-net">
                      <div class="line-section-head"><span>Sign-On Policies (${signOnPols.length})</span></div>
                      ${!signOnPols.length ? `<div class="empty-state" style="padding:12px;">No sign-on policies found.</div>` : `<div class="table-wrap"><table><thead><tr><th>Policy Name</th><th>Type</th><th>Rules</th><th>Active</th><th>Description</th></tr></thead><tbody>${signOnPols.map(sp => `<tr><td>${escapeHtml(sp.name)}</td><td><span class="color-pill pill-vcn">${escapeHtml(sp.policy_type)}</span></td><td>${sp.rules_count}</td><td><span class="status-pill ${sp.active ? "status-enabled" : "status-disabled"}">${sp.active ? "Active" : "Inactive"}</span></td><td>${escapeHtml(sp.description || "-")}</td></tr>`).join("")}</tbody></table></div>`}
                    </div>
                    <div class="line-section inst-card-net">
                      <div class="line-section-head"><span>Password Policies (${pwdPols.length})</span></div>
                      ${!pwdPols.length ? `<div class="empty-state" style="padding:12px;">No password policies found.</div>` : `<div class="table-wrap"><table><thead><tr><th>Policy Name</th><th>Min Length</th><th>Max Length</th><th>Expires (Days)</th><th>Max Incorrect Attempts</th><th>Lockout Duration (Mins)</th><th>Priority</th></tr></thead><tbody>${pwdPols.map(pp => `<tr><td>${escapeHtml(pp.name)}</td><td>${pp.min_length ?? "-"}</td><td>${pp.max_length ?? "-"}</td><td>${pp.password_expires_after ?? "-"}</td><td>${pp.max_incorrect_attempts ?? "-"}</td><td>${pp.lockout_duration ?? "-"}</td><td>${pp.priority ?? "-"}</td></tr>`).join("")}</tbody></table></div>`}
                    </div>
                  </div>`;
              } else if (curTab === "dom_security") {
                pHtml = `
                  <div class="vcn-group-list" style="gap:10px;">
                    <div class="line-section inst-card-net">
                      <div class="line-section-head"><span>Network Perimeters (${netPerims.length})</span></div>
                      ${!netPerims.length ? `<div class="empty-state" style="padding:12px;">No network perimeters configured.</div>` : `<div class="table-wrap"><table><thead><tr><th>Name</th><th>IP Addresses / CIDRs</th><th>Description</th></tr></thead><tbody>${netPerims.map(np => `<tr><td>${escapeHtml(np.name)}</td><td>${(np.ip_addresses || []).map(ip => `<span class="color-pill pill-subnet">${escapeHtml(ip)}</span>`).join(" ") || "-"}</td><td>${escapeHtml(np.description || "-")}</td></tr>`).join("")}</tbody></table></div>`}
                    </div>
                    <div class="line-section inst-card-net">
                      <div class="line-section-head"><span>Account Recovery &amp; Security Questions</span></div>
                      <div class="table-wrap"><table><thead><tr><th>Recovery Factors</th><th>Max Attempts</th><th>Lockout Duration</th><th>Security Questions Required</th><th>Min Answer Length</th></tr></thead><tbody><tr><td>${(secCfg.recovery_factors || []).map(f => `<span class="color-pill pill-rt">${escapeHtml(f)}</span>`).join(" ") || "-"}</td><td>${secCfg.max_attempts ?? "-"}</td><td>${secCfg.lockout_duration ?? "-"}</td><td>${secCfg.sec_questions_required ?? "-"}</td><td>${secCfg.sec_questions_min_answer_len ?? "-"}</td></tr></tbody></table></div>
                    </div>
                  </div>`;
              } else if (curTab === "authentication") {
                pHtml = `<div class="table-wrap"><table><thead><tr><th>Email MFA</th><th>SMS MFA</th><th>TOTP App</th><th>Push Notification</th><th>FIDO Authenticator</th><th>Bypass Code</th><th>MFA Enrollment</th><th>KMSI Enabled</th><th>KMSI Validity (Days)</th></tr></thead><tbody><tr><td>${authCfg.email_enabled ? "Enabled" : "Disabled"}</td><td>${authCfg.sms_enabled ? "Enabled" : "Disabled"}</td><td>${authCfg.totp_enabled ? "Enabled" : "Disabled"}</td><td>${authCfg.push_enabled ? "Enabled" : "Disabled"}</td><td>${authCfg.fido_enabled ? "Enabled" : "Disabled"}</td><td>${authCfg.bypass_code_enabled ? "Enabled" : "Disabled"}</td><td><span class="color-pill pill-vcn">${escapeHtml(authCfg.mfa_enrollment_type || "-")}</span></td><td>${authCfg.kmsi_enabled ? "Enabled" : "Disabled"}</td><td>${authCfg.kmsi_token_validity_days ?? "-"}</td></tr></tbody></table></div>`;
              } else if (curTab === "dom_settings") {
                pHtml = `<div class="table-wrap"><table><thead><tr><th>Diagnostic Level</th><th>Terms Of Use</th><th>Public Signing Cert Access</th><th>Primary Email Required</th><th>Recovery Email Self-Service</th><th>Emit Locked Message</th></tr></thead><tbody><tr><td><span class="color-pill pill-neutral">${escapeHtml(setCfg.diagnostic_level || "-")}</span></td><td>${setCfg.enable_terms_of_use ? "Yes" : "No"}</td><td>${setCfg.signing_cert_public_access ? "Yes" : "No"}</td><td>${setCfg.primary_email_required ? "Yes" : "No"}</td><td>${setCfg.user_allowed_to_set_recovery_email ? "Yes" : "No"}</td><td>${setCfg.emit_locked_message ? "Yes" : "No"}</td></tr></tbody></table></div>`;
              } else if (curTab === "app_gateways") {
                pHtml = !appGws.length
                  ? `<div class="empty-state" style="padding:14px;">No App Gateways configured in this Identity Domain.</div>`
                  : `<div class="table-wrap"><table><thead><tr><th>App Gateway Name</th><th>Type</th><th>Active</th><th>Description</th><th>ID</th></tr></thead><tbody>${appGws.map(cg => `<tr><td>${escapeHtml(cg.display_name)}</td><td>${escapeHtml(cg.type)}</td><td><span class="status-pill ${cg.active ? "status-enabled" : "status-disabled"}">${cg.active ? "Active" : "Inactive"}</span></td><td>${escapeHtml(cg.description || "-")}</td><td>${formatOcidCopy(cg.id)}</td></tr>`).join("")}</tbody></table></div>`;
              } else {
                pHtml = renderTagsHtml(d);
              }
              return `
                <div class="vcn-group-card sec-item-card ${isOpen ? "expanded" : ""}" data-sec-item="${escapeAttr(key)}">
                  <button type="button" class="vcn-group-header" onclick="toggleSecItem('${escapeAttr(key)}')">
                    <div class="vcn-group-left">${chevronSvg()}${ociMonDotHtml(d.id, d.display_name, "Identity Domain")}<span class="vcn-group-title">${escapeHtml(d.display_name)}</span><span class="color-pill pill-vcn">${escapeHtml(d.type || "-")}</span><span class="color-pill pill-rt">${escapeHtml(d.license_type || "-")}</span></div>
                    <div class="vcn-group-right"><span class="color-pill pill-subnet">${users.length} Users</span><span class="color-pill pill-nsg">${groups.length} Groups</span><span class="color-pill pill-gw">${intApps.length + ociSvcs.length} Apps</span>${d.compartment_name && d.compartment_name !== "-" ? `<span class="color-pill pill-comp">${escapeHtml(d.compartment_name)}</span>` : ""}${(d.home_region || d.region) && (d.home_region || d.region) !== "-" ? `<span class="color-pill pill-neutral">${escapeHtml(d.home_region || d.region)}</span>` : ""}${statePillHtml(d.lifecycle_state)}</div>
                  </button>
                  <div class="vcn-group-body">
                    <div class="inner-tabs" style="margin-bottom:12px;flex-wrap:wrap;">${dTabBtn("details", "Details")}${dTabBtn("user_mgmt", "User management", users.length + groups.length)}${dTabBtn("administrators", "Administrators", admins.length)}${dTabBtn("dynamic_groups", "Dynamic groups", dynGroups.length)}${dTabBtn("dir_integrations", "Directory integrations", dirInts.length)}${dTabBtn("integrated_apps", "Integrated applications", intApps.length)}${dTabBtn("oci_services", "Oracle cloud services", ociSvcs.length)}${dTabBtn("domain_policies", "Domain policies", signOnPols.length + pwdPols.length)}${dTabBtn("dom_security", "Security", netPerims.length)}${dTabBtn("authentication", "Authentication")}${dTabBtn("dom_settings", "Settings")}${dTabBtn("app_gateways", "App gateways", appGws.length)}${dTabBtn("tags", "Tags")}</div>
                    <div class="tab-panel-smooth">${pHtml}</div>
                  </div>
                </div>`;
            }).join("")}</div>`;
          }
        } else if (secIdentitySubTab === "network_sources") {
          if (!netSources.length) {
            bodyHtml = `<div class="empty-state">No OCI Network Sources found. Sync your tenancy from Settings → Accounts.</div>`;
          } else {
            bodyHtml = `<div class="vcn-group-list" style="gap:11px;">${netSources.map(ns => {
              const key = `ns::${ns.id}`;
              const isOpen = expandedSecItems.has(key);
              const curTab = secInnerTab[ns.id] || "details";
              const pubList = ns.public_source_list || [];
              const virtList = ns.virtual_source_list || [];
              const svcs = ns.services || [];
              const nsTabBtn = (tId, label, cnt = null) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setSecInnerTab('${escapeAttr(ns.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span>${cnt !== null ? `<span class="tab-count">${cnt}</span>` : ""}</button>`;
              let pHtml = "";
              if (curTab === "details") {
                pHtml = `<div class="table-wrap"><table><thead><tr><th>Network Source Name</th><th>OCID</th><th>Description</th><th>Services</th><th>Public CIDRs</th><th>Virtual VCN Sources</th><th>Compartment</th><th>Created</th><th>State</th></tr></thead><tbody><tr><td>${escapeHtml(ns.display_name)}</td><td>${formatOcidCopy(ns.id)}</td><td>${escapeHtml(ns.description || "-")}</td><td>${svcs.length ? svcs.map(s => `<span class="color-pill pill-rt">${escapeHtml(s)}</span>`).join(" ") : "None"}</td><td>${pubList.length}</td><td>${virtList.length}</td><td><span class="color-pill pill-comp">${escapeHtml(ns.compartment_name || "-")}</span></td><td>${escapeHtml(formatUtc(ns.time_created))}</td><td>${statePillHtml(ns.lifecycle_state)}</td></tr></tbody></table></div>`;
              } else if (curTab === "public_sources") {
                pHtml = !pubList.length
                  ? `<div class="empty-state" style="padding:14px;">No Public IP/CIDR sources configured.</div>`
                  : `<div class="table-wrap"><table><thead><tr><th>#</th><th>Public IP / CIDR</th></tr></thead><tbody>${pubList.map((ip, i) => `<tr><td>${i + 1}</td><td><span class="color-pill pill-subnet">${escapeHtml(ip)}</span></td></tr>`).join("")}</tbody></table></div>`;
              } else if (curTab === "virtual_sources") {
                pHtml = !virtList.length
                  ? `<div class="empty-state" style="padding:14px;">No Virtual VCN sources configured.</div>`
                  : `<div class="table-wrap"><table><thead><tr><th>VCN Name</th><th>VCN OCID</th><th>Allowed IP Ranges / CIDRs</th></tr></thead><tbody>${virtList.map(v => `<tr><td><span class="color-pill pill-vcn">${escapeHtml(v.vcn_name || "-")}</span></td><td>${formatOcidCopy(v.vcn_id)}</td><td>${(v.ip_ranges || []).map(r => `<span class="color-pill pill-subnet">${escapeHtml(r)}</span>`).join(" ") || "All"}</td></tr>`).join("")}</tbody></table></div>`;
              } else {
                pHtml = renderTagsHtml(ns);
              }
              return `
                <div class="vcn-group-card sec-item-card ${isOpen ? "expanded" : ""}" data-sec-item="${escapeAttr(key)}">
                  <button type="button" class="vcn-group-header" onclick="toggleSecItem('${escapeAttr(key)}')">
                    <div class="vcn-group-left">${chevronSvg()}${ociMonDotHtml(ns.id, ns.display_name, "Network Source")}<span class="vcn-group-title">${escapeHtml(ns.display_name)}</span><span class="color-pill pill-subnet">${pubList.length} Public IP(s)</span><span class="color-pill pill-vcn">${virtList.length} VCN Source(s)</span></div>
                    <div class="vcn-group-right"><span class="color-pill pill-rt">${svcs.length} Service(s)</span>${ns.compartment_name && ns.compartment_name !== "-" ? `<span class="color-pill pill-comp">${escapeHtml(ns.compartment_name)}</span>` : ""}${ns.region && ns.region !== "-" ? `<span class="color-pill pill-neutral">${escapeHtml(ns.region)}</span>` : ""}${statePillHtml(ns.lifecycle_state)}</div>
                  </button>
                  <div class="vcn-group-body">
                    <div class="inner-tabs" style="margin-bottom:12px;">${nsTabBtn("details", "Details")}${nsTabBtn("public_sources", "Public Sources", pubList.length)}${nsTabBtn("virtual_sources", "Virtual Sources", virtList.length)}${nsTabBtn("tags", "Tags")}</div>
                    <div class="tab-panel-smooth">${pHtml}</div>
                  </div>
                </div>`;
            }).join("")}</div>`;
          }
        } else if (secIdentitySubTab === "policies") {
          if (!policies.length) {
            bodyHtml = `<div class="empty-state">No OCI IAM Policies found. Sync your tenancy from Settings → Accounts.</div>`;
          } else {
            bodyHtml = `<div class="vcn-group-list" style="gap:11px;">${policies.map(p => {
              const key = `pol::${p.id}`;
              const isOpen = expandedSecItems.has(key);
              const curTab = secInnerTab[p.id] || "details";
              const stmts = p.statements || [];
              const pTabBtn = (tId, label, cnt = null) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setSecInnerTab('${escapeAttr(p.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span>${cnt !== null ? `<span class="tab-count">${cnt}</span>` : ""}</button>`;
              let pHtml = "";
              if (curTab === "details") {
                pHtml = `<div class="table-wrap"><table><thead><tr><th>Policy Name</th><th>OCID</th><th>Description</th><th>Compartment</th><th>Statements</th><th>Version Date</th><th>Created</th><th>State</th></tr></thead><tbody><tr><td>${escapeHtml(p.display_name)}</td><td>${formatOcidCopy(p.id)}</td><td>${escapeHtml(p.description || "-")}</td><td><span class="color-pill pill-comp">${escapeHtml(p.compartment_name || "-")}</span></td><td>${p.statements_count ?? stmts.length}</td><td>${escapeHtml(p.version_date ? formatUtc(p.version_date) : "-")}</td><td>${escapeHtml(formatUtc(p.time_created))}</td><td>${statePillHtml(p.lifecycle_state)}</td></tr></tbody></table></div>`;
              } else if (curTab === "statements") {
                pHtml = !stmts.length
                  ? `<div class="empty-state" style="padding:14px;">No policy statements found.</div>`
                  : `<div class="table-wrap"><table><thead><tr><th>#</th><th>IAM Policy Statement</th></tr></thead><tbody>${stmts.map((st, idx) => `<tr><td>${idx + 1}</td><td style="font-family:monospace;white-space:normal;word-break:break-word;">${escapeHtml(st)}</td></tr>`).join("")}</tbody></table></div>`;
              } else {
                pHtml = renderTagsHtml(p);
              }
              return `
                <div class="vcn-group-card sec-item-card ${isOpen ? "expanded" : ""}" data-sec-item="${escapeAttr(key)}">
                  <button type="button" class="vcn-group-header" onclick="toggleSecItem('${escapeAttr(key)}')">
                    <div class="vcn-group-left">${chevronSvg()}${ociMonDotHtml(p.id, p.display_name, "IAM Policy")}<span class="vcn-group-title">${escapeHtml(p.display_name)}</span><span class="color-pill pill-rt">${stmts.length} Statement(s)</span></div>
                    <div class="vcn-group-right">${p.compartment_name && p.compartment_name !== "-" ? `<span class="color-pill pill-comp">${escapeHtml(p.compartment_name)}</span>` : ""}${p.region && p.region !== "-" ? `<span class="color-pill pill-neutral">${escapeHtml(p.region)}</span>` : ""}${statePillHtml(p.lifecycle_state)}</div>
                  </button>
                  <div class="vcn-group-body">
                    <div class="inner-tabs" style="margin-bottom:12px;">${pTabBtn("details", "Details")}${pTabBtn("statements", "Statements", stmts.length)}${pTabBtn("tags", "Tags")}</div>
                    <div class="tab-panel-smooth">${pHtml}</div>
                  </div>
                </div>`;
            }).join("")}</div>`;
          }
        } else {
          if (!compartments.length) {
            bodyHtml = `<div class="empty-state">No OCI Compartments found. Sync your tenancy from Settings → Accounts.</div>`;
          } else {
            const allComps = securityData.compartments || [];
            const allPols = securityData.iam_policies || [];
            bodyHtml = `<div class="vcn-group-list" style="gap:11px;">${compartments.map(c => {
              const key = `comp::${c.id}`;
              const isOpen = expandedSecItems.has(key);
              const curTab = secInnerTab[c.id] || "details";
              const cName = c.name || c.display_name;
              const childComps = allComps.filter(x => x.parent_id === c.id);
              const compPols = allPols.filter(x => x.compartment_id === c.id || x.compartment_name === cName);
              const cTabBtn = (tId, label, cnt = null) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setSecInnerTab('${escapeAttr(c.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span>${cnt !== null ? `<span class="tab-count">${cnt}</span>` : ""}</button>`;
              let pHtml = "";
              if (curTab === "details") {
                pHtml = `<div class="table-wrap"><table><thead><tr><th>Compartment Name</th><th>OCID</th><th>Description</th><th>Parent Compartment</th><th>Parent OCID</th><th>Accessible</th><th>Child Compartments</th><th>Policies</th><th>Created</th><th>State</th></tr></thead><tbody><tr><td>${escapeHtml(cName)}</td><td>${formatOcidCopy(c.id)}</td><td>${escapeHtml(c.description || "-")}</td><td><span class="color-pill pill-comp">${escapeHtml(c.parent_compartment_name || "Root")}</span></td><td>${c.parent_id ? formatOcidCopy(c.parent_id) : "-"}</td><td>${c.is_accessible ? "Yes" : "No"}</td><td>${c.child_compartments_count ?? childComps.length}</td><td>${c.policies_count ?? compPols.length}</td><td>${escapeHtml(formatUtc(c.time_created))}</td><td>${statePillHtml(c.lifecycle_state)}</td></tr></tbody></table></div>`;
              } else if (curTab === "child_compartments") {
                pHtml = !childComps.length
                  ? `<div class="empty-state" style="padding:14px;">No child compartments under ${escapeHtml(cName)}.</div>`
                  : `<div class="table-wrap"><table><thead><tr><th>Child Compartment</th><th>OCID</th><th>Description</th><th>Policies</th><th>Created</th><th>State</th></tr></thead><tbody>${childComps.map(ch => `<tr><td>${escapeHtml(ch.name || ch.display_name)}</td><td>${formatOcidCopy(ch.id)}</td><td>${escapeHtml(ch.description || "-")}</td><td>${ch.policies_count ?? 0}</td><td>${escapeHtml(formatUtc(ch.time_created))}</td><td>${statePillHtml(ch.lifecycle_state)}</td></tr>`).join("")}</tbody></table></div>`;
              } else if (curTab === "policies") {
                pHtml = !compPols.length
                  ? `<div class="empty-state" style="padding:14px;">No IAM policies defined directly in ${escapeHtml(cName)}.</div>`
                  : `<div class="vcn-group-list" style="gap:8px;">${compPols.map(cp => {
                      const cpKey = `cpol::${c.id}::${cp.id}`;
                      const cpOpen = expandedSecItems.has(cpKey);
                      const cpStmts = cp.statements || [];
                      return `
                        <div class="sub-group-card sec-item-card ${cpOpen ? "expanded" : ""}" data-sec-item="${escapeAttr(cpKey)}">
                          <button type="button" class="sub-group-header" onclick="event.stopPropagation();toggleSecItem('${escapeAttr(cpKey)}')">
                            <div class="vcn-group-left">${chevronSvg()}<span>${escapeHtml(cp.display_name)}</span><span class="color-pill pill-rt">${cpStmts.length} Statement(s)</span></div>
                            <div class="vcn-group-right">${statePillHtml(cp.lifecycle_state)}</div>
                          </button>
                          <div class="sub-group-body">
                            ${cpStmts.length ? `<div class="table-wrap"><table><thead><tr><th>#</th><th>Statement</th></tr></thead><tbody>${cpStmts.map((st, idx) => `<tr><td>${idx + 1}</td><td style="font-family:monospace;white-space:normal;word-break:break-word;">${escapeHtml(st)}</td></tr>`).join("")}</tbody></table></div>` : `<div class="empty-state" style="padding:10px;">No statements.</div>`}
                          </div>
                        </div>`;
                    }).join("")}</div>`;
              } else {
                pHtml = renderTagsHtml(c);
              }
              return `
                <div class="vcn-group-card sec-item-card ${isOpen ? "expanded" : ""}" data-sec-item="${escapeAttr(key)}">
                  <button type="button" class="vcn-group-header" onclick="toggleSecItem('${escapeAttr(key)}')">
                    <div class="vcn-group-left">${chevronSvg()}${ociMonDotHtml(c.id, cName, "Compartment")}<span class="vcn-group-title">${escapeHtml(cName)}</span><span class="color-pill pill-comp">Parent: ${escapeHtml(c.parent_compartment_name || "Root")}</span></div>
                    <div class="vcn-group-right"><span class="color-pill pill-subnet">${c.child_compartments_count ?? childComps.length} Children</span><span class="color-pill pill-rt">${c.policies_count ?? compPols.length} Policies</span>${c.region && c.region !== "-" ? `<span class="color-pill pill-neutral">${escapeHtml(c.region)}</span>` : ""}${statePillHtml(c.lifecycle_state)}</div>
                  </button>
                  <div class="vcn-group-body">
                    <div class="inner-tabs" style="margin-bottom:12px;">${cTabBtn("details", "Details")}${cTabBtn("child_compartments", "Child Compartments", childComps.length)}${cTabBtn("policies", "Policies", compPols.length)}${cTabBtn("tags", "Tags")}</div>
                    <div class="tab-panel-smooth">${pHtml}</div>
                  </div>
                </div>`;
            }).join("")}</div>`;
          }
        }
        target.innerHTML = `<div class="${animClass}">${subTabsHtml}<div class="tab-panel-smooth">${bodyHtml}</div></div>`;
      }
    }

    // ==================== LOAD BALANCING MODULE ====================
    function toggleLbItem(key) {
      const isOpen = expandedLbItems.has(key);
      if (isOpen) expandedLbItems.delete(key);
      else expandedLbItems.add(key);
      const card = Array.from(document.querySelectorAll(".lb-flat-card")).find(el => el.getAttribute("data-lb-item") === key);
      if (card) {
        card.classList.toggle("expanded", !isOpen);
        if (!isOpen) {
          card.classList.add("just-expanded");
          setTimeout(() => card.classList.remove("just-expanded"), 220);
        }
        return;
      }
      renderLbBodyOnly(false);
    }

    function expandAllLb() {
      document.querySelectorAll(".lb-flat-card").forEach(el => {
        const k = el.getAttribute("data-lb-item");
        if (k) expandedLbItems.add(k);
      });
      renderLbBodyOnly(false);
    }

    function collapseAllLb() {
      expandedLbItems.clear();
      renderLbBodyOnly(false);
    }

    function lbHealthPillHtml(status) {
      const s = (status || "UNKNOWN").toUpperCase();
      const cls = s === "OK"
        ? "status-enabled"
        : (s === "WARNING" ? "status-warning" : ((s === "CRITICAL" || s === "ERROR") ? "status-error" : "status-disabled"));
      return `<span class="status-pill ${cls}">Health: ${escapeHtml(s)}</span>`;
    }

    function renderLbFlowBarHtml(lb, vipText, vcnText, subText) {
      const listeners = lb.listeners || [];
      const backendSets = lb.backend_sets || [];
      let totalBe = 0;
      let okBe = 0;
      let critBe = 0;
      backendSets.forEach(bs => {
        (bs.backends || []).forEach(be => {
          totalBe += 1;
          const st = (be.health_status || "").toUpperCase();
          if (st === "OK") okBe += 1;
          else if (st === "CRITICAL" || st === "ERROR") critBe += 1;
        });
      });

      const arrowSvg = `<div class="lb-flow-arrow"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M5 12h14M13 6l6 6-6 6"/></svg></div>`;
      const listenerBadges = listeners.length
        ? listeners.slice(0, 3).map(l => `<span class="color-pill pill-subnet">${escapeHtml(l.protocol)}:${l.port ?? "-"}</span>`).join(" ") + (listeners.length > 3 ? `<span class="color-pill pill-neutral">+${listeners.length - 3}</span>` : "")
        : `<span class="color-pill pill-neutral">None</span>`;
      const bsBadges = backendSets.length
        ? backendSets.slice(0, 3).map(bs => `<span class="color-pill pill-rt">${escapeHtml(bs.name)}</span>`).join(" ") + (backendSets.length > 3 ? `<span class="color-pill pill-neutral">+${backendSets.length - 3}</span>` : "")
        : `<span class="color-pill pill-neutral">None</span>`;

      return `
        <div class="lb-flow-bar">
          <div class="lb-flow-node">
            <div class="lb-flow-node-title"><span class="dot-indicator" style="background:var(--gw-accent);"></span>Virtual IP &amp; Subnet</div>
            <div class="lb-flow-node-main">${escapeHtml(vipText || "-")}</div>
            <div class="lb-flow-node-sub">
              <span class="color-pill ${lb.is_private ? "pill-neutral" : "pill-gw"}">${escapeHtml(lb.access_type)}</span>
              <span class="color-pill pill-vcn">${escapeHtml(vcnText)}</span>
              <span class="color-pill pill-subnet">${escapeHtml(subText)}</span>
            </div>
          </div>
          ${arrowSvg}
          <div class="lb-flow-node">
            <div class="lb-flow-node-title"><span class="dot-indicator" style="background:var(--subnet-accent);"></span>Listeners (${listeners.length})</div>
            <div class="lb-flow-node-main">${listeners.length ? escapeHtml(listeners.map(l => l.name).slice(0, 2).join(", ")) : "No Listeners"}</div>
            <div class="lb-flow-node-sub">${listenerBadges}</div>
          </div>
          ${arrowSvg}
          <div class="lb-flow-node">
            <div class="lb-flow-node-title"><span class="dot-indicator" style="background:var(--rt-accent);"></span>Backend Sets (${backendSets.length})</div>
            <div class="lb-flow-node-main">${backendSets.length ? escapeHtml(backendSets.map(b => b.policy).slice(0, 2).join(", ")) : "No Backend Sets"}</div>
            <div class="lb-flow-node-sub">${bsBadges}</div>
          </div>
          ${arrowSvg}
          <div class="lb-flow-node">
            <div class="lb-flow-node-title"><span class="dot-indicator" style="background:${critBe > 0 ? "#dc2626" : "#16a34a"};"></span>Backend Health</div>
            <div class="lb-flow-node-main">${okBe} / ${totalBe} Targets Healthy</div>
            <div class="lb-flow-node-sub">${lbHealthPillHtml(lb.health_status)}</div>
          </div>
        </div>
      `;
    }

