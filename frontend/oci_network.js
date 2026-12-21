// Extracted OCI UI module: oci_network.js
    function renderNetworking(container, stageClass) {
      const syncInfo = networkData.sync_info || {};
      const errorHtml = apiError
        ? `<div class="alert-error"><span>${escapeHtml(apiError)}</span></div>`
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
            <div class="sync-controls" id="syncControlsBar"></div>
          </div>
          <div class="net-tabs" id="netTabsBar"></div>
          <div class="tab-toolbar" id="tabFilterToolbar"></div>
          <div id="netTabBody" style="flex:1;display:flex;flex-direction:column;"></div>
        </div>
      `;

      renderNetworkingControlsAndBody(false);
    }

    function renderNetworkingControlsAndBody(animateBody) {
      const summary = networkData.summary || {};

      const controlsEl = document.getElementById("syncControlsBar");
      if (controlsEl) {
        const tenancyOpts = [
          { value: "ALL", label: "All Tenancies", color: "#64748b" },
          ...ociTenancies.map(t => ({ value: t.id, label: t.tenancy_name || "Tenancy", color: "#c74634" }))
        ];
        const allRegions = Array.from(new Set([
          ...(networkData.vcns || []).map(x => x.region),
          ...(networkData.subnets || []).map(x => x.region),
          ...(networkData.gateways || []).map(x => x.region)
        ].filter(Boolean))).sort();
        const regionOpts = [
          { value: "ALL", label: "All Regions", color: "#64748b" },
          ...allRegions.map(r => ({ value: r, label: r, color: "#0ea5e9" }))
        ];

        const netAllRegs = getOciTenancyRegions(selectedTenancyFilter, networkData.vcns || []);
        const netRegionOpts = [
          { value: "ALL", label: "All Regions", color: "#64748b" },
          ...netAllRegs.map(r => ({ value: r, label: r, color: "#0ea5e9" }))
        ];

        controlsEl.innerHTML = `
          ${buildGraphicDropdown("tenancy", "tenancy", selectedTenancyFilter, tenancyOpts, "#c74634")}
          ${selectedTenancyFilter !== "ALL" ? buildGraphicDropdown("region", "region", selectedRegionFilter, netRegionOpts, "#0ea5e9") : ""}
          <input type="text" class="filter-input" id="netSearchBox" placeholder="Search component or CIDR..." value="${escapeHtml(searchFilter)}" oninput="searchFilter=this.value; renderNetworkingBodyOnly(false);" />
          <button type="button" class="btn-primary" onclick="syncNetworkNow()" ${isSyncing ? "disabled" : ""}>
            ${isSyncing ? "Syncing Networking..." : "Sync Networking"}
          </button>
        `;
      }

      const tabsEl = document.getElementById("netTabsBar");
      if (tabsEl) {
        const tabCountMap = {
          vcn: summary.vcns || 0,
          subnet: summary.subnets || 0,
          route_tables: summary.route_tables || 0,
          security_rules: summary.security_rules || 0,
          nsg: summary.nsgs || 0,
          gateways: summary.gateways || 0,
          psc: summary.private_service_accesses ?? (networkData.private_service_accesses || []).length
        };
        tabsEl.innerHTML = NETWORK_TABS.map(tab => {
          const cnt = tabCountMap[tab.id];
          const countBadge = cnt !== null
            ? `<span class="tab-count">${cnt}</span>`
            : `<span class="badge-soon">Coming Soon</span>`;
          return `
            <button type="button" class="net-tab ${activeNetTab === tab.id ? "active" : ""}" data-tab="${tab.id}" onclick="setNetTab('${tab.id}')">
              ${tabIconSvg(tab.id)}<span>${escapeHtml(tab.label)}</span>
              ${countBadge}
            </button>
          `;
        }).join("");
      }

      const toolbarEl = document.getElementById("tabFilterToolbar");
      if (toolbarEl) {
        if (ociTenancies.length === 0) {
          toolbarEl.innerHTML = "";
        } else {
          const scopedVcns = getScopedVcns();
          const vcnOpts = [
            { value: "ALL", label: "All VCNs", color: "var(--vcn-accent)" },
            ...scopedVcns.map(v => ({ value: v.id, label: v.display_name, color: "var(--vcn-accent)" }))
          ];

          const allComps = Array.from(new Set(scopedVcns.map(v => v.compartment_name).filter(Boolean))).sort();
          const compListOpts = [
            { value: "ALL", label: "All Compartments", color: "var(--comp-accent)" },
            ...allComps.map(c => ({ value: c, label: c, color: "var(--comp-accent)" }))
          ];

          const scopedSubnets = (networkData.subnets || []).filter(s => {
            if (selectedTenancyFilter !== "ALL" && s.tenancy_id !== selectedTenancyFilter) return false;
            if (selectedRegionFilter !== "ALL" && s.region !== selectedRegionFilter) return false;
            if (selectedCompartmentFilter !== "ALL" && s.compartment_name !== selectedCompartmentFilter) return false;
            if (selectedVcnFilter !== "ALL" && s.vcn_id !== selectedVcnFilter) return false;
            return true;
          });
          const subnetOpts = [
            { value: "ALL", label: "All Subnets", color: "var(--subnet-accent)" },
            ...scopedSubnets.map(s => ({ value: s.id, label: s.display_name, color: "var(--subnet-accent)" }))
          ];

          const compInfo = activeNetTab === "vcn" ? null : getComponentFilterOptions();

          const leftFilters = `
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              ${allComps.length > 1 ? buildGraphicDropdown("compScope", "compartment", selectedCompartmentFilter, compListOpts, "var(--comp-accent)") : ""}
              ${buildGraphicDropdown("vcnFilter", "vcn", selectedVcnFilter, vcnOpts, "var(--vcn-accent)")}
              ${buildGraphicDropdown("subnetFilter", "subnet", selectedSubnetFilter, subnetOpts, "var(--subnet-accent)")}
              ${compInfo && compInfo.options.length > 1 ? buildGraphicDropdown("compFilter", "component", selectedComponentFilter, compInfo.options, compInfo.color) : ""}
              ${activeNetTab === "gateways" ? renderGatewayPillsHtml() : ""}
            </div>
          `;
          const rightActions = `
            <div style="display:flex;align-items:center;gap:6px;">
              <button type="button" class="btn-secondary" onclick="expandAllVisibleGroups()">Expand All</button>
              <button type="button" class="btn-secondary" onclick="collapseAllGroups()">Collapse All</button>
            </div>
          `;
          toolbarEl.innerHTML = leftFilters + rightActions;
        }
      }

      renderNetworkingBodyOnly(animateBody);
    }

    function getScopedVcns() {
      return (networkData.vcns || []).filter(v => {
        if (selectedTenancyFilter !== "ALL" && v.tenancy_id !== selectedTenancyFilter) return false;
        if (selectedRegionFilter !== "ALL" && v.region !== selectedRegionFilter) return false;
        if (selectedCompartmentFilter !== "ALL" && v.compartment_name !== selectedCompartmentFilter) return false;
        return true;
      });
    }

    function getComponentFilterOptions() {
      const filterByScope = (arr) => (arr || []).filter(item => {
        if (selectedTenancyFilter !== "ALL" && item.tenancy_id !== selectedTenancyFilter) return false;
        if (selectedRegionFilter !== "ALL" && item.region !== selectedRegionFilter) return false;
        if (selectedCompartmentFilter !== "ALL" && item.compartment_name !== selectedCompartmentFilter) return false;
        if (selectedVcnFilter !== "ALL" && item.vcn_id !== selectedVcnFilter && item.id !== selectedVcnFilter) return false;
        return true;
      });

      const mapByTab = {
        subnet: { label: "All Subnets", color: "var(--subnet-accent)", items: filterByScope(networkData.subnets) },
        route_tables: { label: "All Route Tables", color: "var(--rt-accent)", items: filterByScope(networkData.route_tables) },
        security_rules: { label: "All Security Lists", color: "var(--sec-accent)", items: filterByScope(networkData.security_lists) },
        nsg: { label: "All NSGs", color: "var(--nsg-accent)", items: filterByScope(networkData.nsgs) },
        gateways: { label: "All Gateways", color: "var(--gw-accent)", items: filterByScope(networkData.gateways) }
      };

      const cfg = mapByTab[activeNetTab] || { label: "All", color: "#64748b", items: [] };
      const uniqueNames = Array.from(new Set(cfg.items.map(i => i.display_name).filter(Boolean))).sort();
      return {
        color: cfg.color,
        options: [
          { value: "ALL", label: cfg.label, color: cfg.color },
          ...uniqueNames.map(name => ({ value: name, label: name, color: cfg.color }))
        ]
      };
    }

    function renderGatewayPillsHtml() {
      const gwTypes = ["ALL", "Internet Gateway", "NAT Gateway", "Service Gateway", "DRG", "Local Peering Gateway"];
      return gwTypes.map(t => `
        <button type="button" class="gw-pill ${gatewayTypeFilter === t ? "active" : ""}" onclick="gatewayTypeFilter='${t}'; renderNetworkingControlsAndBody(false);">
          ${t === "ALL" ? "All Types" : escapeHtml(t)}
        </button>
      `).join("");
    }

    function expandAllVisibleGroups() {
      document.querySelectorAll(".vcn-group-card").forEach(el => {
        const key = el.getAttribute("data-vcn-key");
        if (key) expandedVcnGroups.add(key);
      });
      renderNetworkingBodyOnly(false);
    }

    function collapseAllGroups() {
      expandedVcnGroups.clear();
      expandedSubCards.clear();
      renderNetworkingBodyOnly(false);
    }

    function filterResourceList(items, extraSearchFn) {
      const q = searchFilter.trim().toLowerCase();
      const subObj = selectedSubnetFilter !== "ALL"
        ? (networkData.subnets || []).find(s => s.id === selectedSubnetFilter)
        : null;
      return (items || []).filter(item => {
        if (selectedTenancyFilter !== "ALL" && item.tenancy_id !== selectedTenancyFilter) return false;
        if (selectedRegionFilter !== "ALL" && item.region !== selectedRegionFilter) return false;
        if (selectedCompartmentFilter !== "ALL" && item.compartment_name !== selectedCompartmentFilter) return false;
        if (selectedVcnFilter !== "ALL" && item.vcn_id !== selectedVcnFilter && item.id !== selectedVcnFilter) return false;
        if (subObj) {
          if (item.cidr_blocks !== undefined) {
            if (item.id !== subObj.vcn_id) return false;
          } else if (item.subnet_access !== undefined) {
            if (item.id !== subObj.id) return false;
          } else if (item.ingress_security_rules !== undefined || item.egress_security_rules !== undefined) {
            if (!(subObj.security_list_ids || []).includes(item.id)) return false;
          } else if (item.attached_vnics !== undefined) {
            if (!(item.attached_vnics || []).some(v => v.subnet_id === subObj.id || v.subnet_name === subObj.display_name)) return false;
          } else if (item.route_rules !== undefined || (item.rules !== undefined && activeNetTab === "route_tables")) {
            if (item.id !== subObj.route_table_id) return false;
          } else if (item.vcn_id && item.vcn_id !== subObj.vcn_id) {
            return false;
          }
        }
        if (selectedComponentFilter !== "ALL" && item.display_name !== selectedComponentFilter) return false;
        if (!q) return true;
        const txt = [
          item.display_name,
          item.vcn_name,
          item.cidr_block,
          item.compartment_name,
          item.region,
          extraSearchFn ? extraSearchFn(item) : ""
        ].join(" ").toLowerCase();
        return txt.includes(q);
      });
    }

    function groupItemsByVcn(items) {
      const vcnMap = new Map();
      (networkData.vcns || []).forEach(v => vcnMap.set(v.id, v));

      const groups = new Map();
      items.forEach(item => {
        const vcnKey = item.vcn_id || "__unattached__";
        if (!groups.has(vcnKey)) {
          const vcnMeta = vcnMap.get(vcnKey);
          groups.set(vcnKey, {
            key: `${activeNetTab}::${vcnKey}`,
            vcnId: vcnKey,
            vcnName: vcnMeta ? vcnMeta.display_name : (item.vcn_name || "Unattached / Tenancy Level"),
            cidr: vcnMeta ? ((vcnMeta.cidr_blocks && vcnMeta.cidr_blocks.length ? vcnMeta.cidr_blocks : [vcnMeta.cidr_block]).filter(Boolean).join(", ")) : "",
            compartment: vcnMeta ? vcnMeta.compartment_name : item.compartment_name,
            region: vcnMeta ? vcnMeta.region : item.region,
            items: []
          });
        }
        groups.get(vcnKey).items.push(item);
      });
      return Array.from(groups.values());
    }

    function renderNetworkingBodyOnly(animate = false) {
      const target = document.getElementById("netTabBody");
      if (!target) return;
      const animClass = animate ? "animate-stage" : "";

      if (ociTenancies.length === 0) {
        target.innerHTML = `
          <div class="empty-state ${animClass}">
            No Oracle Cloud tenancy onboarded yet.<br/>
            Go to Settings or click the Oracle Cloud logo above to authenticate a tenancy, then sync live networking components.
          </div>
        `;
        return;
      }

      let html = "";
      if (activeNetTab === "vcn") html = renderVcnGroupsView();
      else if (activeNetTab === "subnet") html = renderSubnetGroupedView();
      else if (activeNetTab === "route_tables") html = renderRouteTablesGroupedView();
      else if (activeNetTab === "security_rules") html = renderSecurityRulesGroupedView();
      else if (activeNetTab === "nsg") html = renderNsgGroupedView();
      else if (activeNetTab === "gateways") html = renderGatewaysGroupedView();
      else if (activeNetTab === "psc") html = renderPrivateServiceAccessView();

      target.innerHTML = `<div class="${animClass}">${html}</div>`;
    }

    let psaInnerTabByKey = {};
    function setPsaInnerTab(psaKey, tabId) {
      psaInnerTabByKey[psaKey] = tabId;
      renderNetworkingBodyOnly(false);
    }

    function renderPrivateServiceAccessView() {
      const items = filterResourceList(
        networkData.private_service_accesses || [],
        p => `${p.display_name || ""} ${p.service_name || ""} ${p.ipv4_ip || ""} ${(p.fqdns || []).join(" ")} ${p.vcn_name || ""} ${p.subnet_name || ""} ${p.compartment_name || ""} ${p.region || ""}`
      );
      if (items.length === 0) {
        return `<div class="empty-state">No Private Service Access (PSA) endpoints found in your synced tenancy. Create a PSA endpoint in OCI Networking and click Sync Networking.</div>`;
      }
      return `<div class="line-stack">${items.map(p => {
        const psaKey = `psa_${p.id}`;
        const isOpen = expandedVcnGroups.has(psaKey);
        const curTab = psaInnerTabByKey[psaKey] || "details";
        const fqdns = (p.fqdns && p.fqdns.length) ? p.fqdns : (p.service_fqdns || []);
        const nsgs = p.nsgs || [];
        const zprAttrs = p.security_attributes || [];
        const vnic = p.vnic || {};
        const freeTags = Object.entries(p.freeform_tags || {});
        const defTags = [];
        Object.entries(p.defined_tags || {}).forEach(([ns, kv]) => {
          if (kv && typeof kv === "object") Object.entries(kv).forEach(([k, v]) => defTags.push([`${ns}.${k}`, v]));
        });
        const st = String(p.lifecycle_state || "-").toUpperCase();
        const stCls = st === "ACTIVE" || st === "AVAILABLE" ? "status-enabled" : (st === "FAILED" || st === "DELETED" ? "status-error" : "status-warning");

        let tabHtml = "";
        if (curTab === "details") {
          tabHtml = `
            <div class="line-kv-list">
              <div class="line-kv-row"><span class="line-kv-label">Display Name</span><span class="line-kv-val">${escapeHtml(p.display_name || "-")}</span></div>
              <div class="line-kv-row"><span class="line-kv-label">Endpoint OCID</span><span class="line-kv-val">${formatOcidCopy(p.id)}</span></div>
              <div class="line-kv-row"><span class="line-kv-label">Target OCI Service</span><span class="line-kv-val">${escapeHtml(p.service_name || "-")}${p.service_description ? ` — ${escapeHtml(p.service_description)}` : ""}</span></div>
              <div class="line-kv-row"><span class="line-kv-label">Service OCID</span><span class="line-kv-val">${formatOcidCopy(p.service_id)}</span></div>
              <div class="line-kv-row"><span class="line-kv-label">VCN / Subnet</span><span class="line-kv-val"><span class="color-pill pill-vcn">${escapeHtml(p.vcn_name || "-")}</span> <span class="color-pill pill-subnet">${escapeHtml(p.subnet_name || "-")}</span></span></div>
              <div class="line-kv-row"><span class="line-kv-label">Private IPv4</span><span class="line-kv-val">${escapeHtml(p.ipv4_ip || "-")}</span></div>
              <div class="line-kv-row"><span class="line-kv-label">IPv6 Supported</span><span class="line-kv-val">${p.is_v6_enabled ? "Yes" : "No"}</span></div>
              <div class="line-kv-row"><span class="line-kv-label">Description</span><span class="line-kv-val">${escapeHtml(p.description || "-")}</span></div>
              <div class="line-kv-row"><span class="line-kv-label">Compartment / Region</span><span class="line-kv-val">${escapeHtml(p.compartment_name || "-")} · ${escapeHtml(p.region || "-")}</span></div>
              <div class="line-kv-row"><span class="line-kv-label">Created / Updated</span><span class="line-kv-val">${escapeHtml(formatUtc(p.time_created))} / ${escapeHtml(formatUtc(p.time_updated))}</span></div>
            </div>
          `;
        } else if (curTab === "fqdns") {
          tabHtml = fqdns.length ? `
            <div class="table-wrap"><table>
              <thead><tr><th>Private DNS FQDN</th><th>Private IPv4 Target</th><th>Resolution Scope</th><th>Service</th></tr></thead>
              <tbody>${fqdns.map(f => `<tr><td>${escapeHtml(f)}</td><td><span class="color-pill pill-neutral">${escapeHtml(p.ipv4_ip || "-")}</span></td><td>Private VCN DNS</td><td>${escapeHtml(p.service_name || "-")}</td></tr>`).join("")}</tbody>
            </table></div>
          ` : `<div class="empty-state">No FQDNs reported for this PSA endpoint.</div>`;
        } else if (curTab === "vnic") {
          tabHtml = `
            <div class="line-kv-list">
              <div class="line-kv-row"><span class="line-kv-label">VNIC OCID</span><span class="line-kv-val">${formatOcidCopy(p.vnic_id || vnic.id)}</span></div>
              <div class="line-kv-row"><span class="line-kv-label">VNIC Display Name</span><span class="line-kv-val">${escapeHtml(vnic.display_name || "-")}</span></div>
              <div class="line-kv-row"><span class="line-kv-label">Private IPv4</span><span class="line-kv-val">${escapeHtml(vnic.private_ip || p.ipv4_ip || "-")}</span></div>
              <div class="line-kv-row"><span class="line-kv-label">MAC Address</span><span class="line-kv-val">${escapeHtml(vnic.mac_address || "-")}</span></div>
              <div class="line-kv-row"><span class="line-kv-label">Hostname Label</span><span class="line-kv-val">${escapeHtml(vnic.hostname_label || "-")}</span></div>
              <div class="line-kv-row"><span class="line-kv-label">Source/Dest Check</span><span class="line-kv-val">${vnic.id ? (vnic.skip_source_dest_check ? "Skipped" : "Checked") : "-"}</span></div>
              <div class="line-kv-row"><span class="line-kv-label">VNIC State</span><span class="line-kv-val">${escapeHtml(vnic.lifecycle_state || "-")}</span></div>
            </div>
          `;
        } else if (curTab === "security") {
          const nsgCards = nsgs.length ? nsgs.map(n => {
            const subKey = `psa_nsg_${p.id}_${n.id}`;
            const subOpen = expandedSubCards.has(subKey);
            const rules = n.rules || [];
            return `
              <div class="sub-group-card ${subOpen ? "expanded" : ""}">
                <button type="button" class="sub-group-header" onclick="toggleSubCard('${escapeAttr(subKey)}')">
                  <div class="vcn-group-left">
                    <span class="chevron-icon">▶</span>
                    <span class="color-pill pill-nsg">${escapeHtml(n.display_name || "-")}</span>
                    <span style="font-size:13.8px;color:var(--text-muted);">${rules.length} Rule(s)</span>
                  </div>
                  <div class="vcn-group-right">${formatOcidCopy(n.id)}</div>
                </button>
                <div class="sub-group-body">
                  ${rules.length ? `<div class="table-wrap"><table>
                    <thead><tr><th>Direction</th><th>Protocol</th><th>Source / Destination</th><th>Ports</th><th>Stateless</th><th>Description</th></tr></thead>
                    <tbody>${rules.map(r => `<tr><td><span class="color-pill ${r.direction === "INGRESS" ? "pill-subnet" : "pill-gw"}">${escapeHtml(r.direction || "-")}</span></td><td>${escapeHtml(r.protocol_name || r.protocol || "-")}</td><td>${escapeHtml(r.source || r.destination || "-")}</td><td>${escapeHtml(r.destination_port_range || "All")}</td><td>${r.is_stateless ? "Yes" : "No"}</td><td>${escapeHtml(r.description || "-")}</td></tr>`).join("")}</tbody>
                  </table></div>` : `<div style="padding:8px;color:var(--text-muted);">No NSG rules defined.</div>`}
                </div>
              </div>
            `;
          }).join("") : `<div style="color:var(--text-muted);font-size:14.4px;">No Network Security Groups attached to this PSA endpoint.</div>`;

          const zprHtml = zprAttrs.length ? `
            <div class="table-wrap" style="margin-top:8px;"><table>
              <thead><tr><th>ZPR Namespace</th><th>Security Attribute</th><th>Value</th></tr></thead>
              <tbody>${zprAttrs.map(z => `<tr><td>${escapeHtml(z.namespace)}</td><td>${escapeHtml(z.attribute)}</td><td><span class="color-pill pill-sec">${escapeHtml(z.value)}</span></td></tr>`).join("")}</tbody>
            </table></div>
          ` : `<div style="color:var(--text-muted);font-size:14.4px;margin-top:6px;">No Zero-Trust Packet Routing (ZPR) security attributes assigned.</div>`;

          tabHtml = `<div style="display:flex;flex-direction:column;gap:8px;"><div style="font-size:14.9px;color:var(--text-primary);">Attached Network Security Groups (${nsgs.length})</div>${nsgCards}<div style="font-size:14.9px;color:var(--text-primary);margin-top:6px;">Zero-Trust Packet Routing (ZPR) Attributes (${zprAttrs.length})</div>${zprHtml}</div>`;
        } else if (curTab === "tags") {
          tabHtml = (freeTags.length || defTags.length) ? `
            <div class="table-wrap"><table>
              <thead><tr><th>Type</th><th>Key</th><th>Value</th></tr></thead>
              <tbody>
                ${freeTags.map(([k, v]) => `<tr><td>Freeform</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`).join("")}
                ${defTags.map(([k, v]) => `<tr><td>Defined</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`).join("")}
              </tbody>
            </table></div>
          ` : `<div class="empty-state">No tags configured on this PSA endpoint.</div>`;
        }

        return `
          <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-vcn-key="${escapeAttr(psaKey)}">
            <button type="button" class="vcn-group-header" onclick="toggleVcnGroup('${escapeAttr(psaKey)}')">
              <div class="vcn-group-left">
                <span class="chevron-icon">▶</span>
                ${ociMonDotHtml(p.id, p.display_name, "Private Service Access")}
                <span class="vcn-group-title">${escapeHtml(p.display_name || "-")}</span>
                <span class="color-pill pill-sec">${escapeHtml(p.service_name || "-")}</span>
                <span class="color-pill pill-neutral">${escapeHtml(p.ipv4_ip || "-")}</span>
              </div>
              <div class="vcn-group-right">
                <span class="color-pill pill-vcn">VCN: ${escapeHtml(p.vcn_name || "-")}</span>
                <span class="color-pill pill-subnet">Subnet: ${escapeHtml(p.subnet_name || "-")}</span>
                <span class="color-pill pill-nsg">${nsgs.length} NSG</span>
                <span class="color-pill pill-comp">${escapeHtml(p.compartment_name || "-")}</span>
                <span class="color-pill pill-neutral">${escapeHtml(p.region || "-")}</span>
                <span class="status-pill ${stCls}">${escapeHtml(st)}</span>
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="inner-tabs">
                <button type="button" class="inner-tab ${curTab === "details" ? "active" : ""}" onclick="setPsaInnerTab('${escapeAttr(psaKey)}','details')">Details</button>
                <button type="button" class="inner-tab ${curTab === "fqdns" ? "active" : ""}" onclick="setPsaInnerTab('${escapeAttr(psaKey)}','fqdns')">FQDNs &amp; Private DNS (${fqdns.length})</button>
                <button type="button" class="inner-tab ${curTab === "vnic" ? "active" : ""}" onclick="setPsaInnerTab('${escapeAttr(psaKey)}','vnic')">VNIC &amp; Networking</button>
                <button type="button" class="inner-tab ${curTab === "security" ? "active" : ""}" onclick="setPsaInnerTab('${escapeAttr(psaKey)}','security')">NSGs &amp; ZPR (${nsgs.length + zprAttrs.length})</button>
                <button type="button" class="inner-tab ${curTab === "tags" ? "active" : ""}" onclick="setPsaInnerTab('${escapeAttr(psaKey)}','tags')">Tags (${freeTags.length + defTags.length})</button>
              </div>
              <div class="inner-tab-panel oci-db-panel-anim">${tabHtml}</div>
            </div>
          </div>
        `;
      }).join("")}</div>`;
    }

    function vcnIconSvg() {
      return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="3"/><path d="M3 9h18M9 21V9"/></svg>`;
    }

    function chevronSvg() {
      return `<svg class="chevron-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 18 15 12 9 6"/></svg>`;
    }

    function renderVcnGroupsView() {
      const vcns = filterResourceList(networkData.vcns, v => `${(v.cidr_blocks || []).join(" ")} ${v.dns_label} ${v.vcn_domain_name}`);
      if (vcns.length === 0) {
        return `<div class="empty-state">No VCNs match the current filter. Click Sync Now to fetch from Oracle Cloud.</div>`;
      }

      const cards = vcns.map(v => {
        const groupKey = `vcn::${v.id}`;
        const isOpen = isFilteredActive() || expandedVcnGroups.has(groupKey);
        const cidrs = (v.cidr_blocks && v.cidr_blocks.length ? v.cidr_blocks : [v.cidr_block]).filter(Boolean);
        const ipv6Cidrs = (v.ipv6_cidr_blocks || []).filter(Boolean);
        const childSubnets = (networkData.subnets || []).filter(s => s.vcn_id === v.id);
        const childRts = (networkData.route_tables || []).filter(r => r.vcn_id === v.id);
        const childSls = (networkData.security_lists || []).filter(s => s.vcn_id === v.id);
        const childNsgs = (networkData.nsgs || []).filter(n => n.vcn_id === v.id);
        const childGws = (networkData.gateways || []).filter(g => g.vcn_id === v.id);

        const defRtObj = childRts.find(r => r.id === v.default_route_table_id);
        const defSlObj = childSls.find(s => s.id === v.default_security_list_id);

        const subnetRows = childSubnets.length === 0
          ? `<tr><td colspan="9">No subnets created in this VCN.</td></tr>`
          : childSubnets.map(s => `
              <tr>
                <td>${escapeHtml(s.display_name)}</td>
                <td><span class="color-pill pill-subnet">${escapeHtml(s.cidr_block)}</span></td>
                <td><span class="status-pill ${s.subnet_access === "Public" ? "status-enabled" : "status-disabled"}">${escapeHtml(s.subnet_access || "-")}</span></td>
                <td>${escapeHtml(s.availability_domain || "-")}</td>
                <td>${escapeHtml(s.virtual_router_ip || "-")}</td>
                <td>${escapeHtml(s.subnet_domain_name || s.dns_label || "-")}</td>
                <td><span class="color-pill pill-rt">${escapeHtml(s.route_table_name || "-")}</span></td>
                <td>${(s.security_list_names || []).length ? s.security_list_names.map(sl => `<span class="color-pill pill-sec">${escapeHtml(sl)}</span>`).join(" ") : "-"}</td>
                <td><span class="status-pill status-enabled">${escapeHtml(s.lifecycle_state)}</span></td>
              </tr>
            `).join("");

        const gwRows = childGws.length === 0
          ? `<tr><td colspan="6">No gateways attached to this VCN.</td></tr>`
          : childGws.map(g => {
              let statusText = "Active";
              let statusCls = "status-enabled";
              if (g.block_traffic === true || g.is_enabled === false) {
                statusText = g.block_traffic ? "Traffic Blocked" : "Disabled";
                statusCls = "status-disabled";
              } else if (g.is_enabled === true) {
                statusText = "Enabled";
              }
              const extraParts = [];
              if (g.nat_ip) extraParts.push(`NAT IP: ${g.nat_ip}`);
              if (g.services && g.services.length) extraParts.push(`Services: ${g.services.join(", ")}`);
              if (g.attachments && g.attachments.length) {
                const thisVcnAtt = g.attachments.find(a =>
                  typeof a === "object" && (a.vcn_id === v.id || a.network_id === v.id)
                );
                if (thisVcnAtt) {
                  extraParts.push(`Attachment: ${thisVcnAtt.display_name || v.display_name || "-"} (${thisVcnAtt.lifecycle_state || "ATTACHED"})`);
                } else if (curTab === "metrics") {
                  pHtml = renderOciMetricsTabHtml("fastconnect", vc.id, "oci_fastconnect");
                } else {
                  extraParts.push(`${g.attachments.length} Attachment${g.attachments.length === 1 ? "" : "s"}`);
                }
              }
              if (g.peering_status) extraParts.push(`Peering: ${g.peering_status}`);
              if (g.peer_advertised_cidr) extraParts.push(`Peer CIDR: ${g.peer_advertised_cidr}`);
              return `
                <tr>
                  <td>${escapeHtml(g.display_name)}</td>
                  <td><span class="color-pill pill-gw">${escapeHtml(g.gateway_type)}</span></td>
                  <td><span class="status-pill ${statusCls}">${escapeHtml(statusText)}</span></td>
                  <td>${extraParts.length ? escapeHtml(extraParts.join(" · ")) : "-"}</td>
                  <td><span class="color-pill pill-comp">${escapeHtml(g.compartment_name)}</span></td>
                  <td><span class="status-pill status-enabled">${escapeHtml(g.lifecycle_state)}</span></td>
                </tr>
              `;
            }).join("");

        const rtRuleRows = [];
        childRts.forEach(rt => {
          const rules = rt.route_rules || [];
          if (rules.length === 0) {
            rtRuleRows.push(`
              <tr>
                <td><span class="color-pill pill-rt">${escapeHtml(rt.display_name)}</span></td>
                <td colspan="4" style="color:var(--text-muted);">No route rules defined</td>
                <td><span class="status-pill status-enabled">${escapeHtml(rt.lifecycle_state)}</span></td>
              </tr>
            `);
          } else {
            rules.forEach(rule => {
              rtRuleRows.push(`
                <tr>
                  <td><span class="color-pill pill-rt">${escapeHtml(rt.display_name)}</span></td>
                  <td><span class="color-pill pill-vcn">${escapeHtml(rule.destination || "-")}</span></td>
                  <td>${escapeHtml(rule.destination_type || "-")}</td>
                  <td><span class="color-pill pill-gw">${escapeHtml(rule.network_entity_name || "-")}</span></td>
                  <td>${escapeHtml(rule.route_type || "STATIC")}${rule.description ? ` · ${escapeHtml(rule.description)}` : ""}</td>
                  <td><span class="status-pill status-enabled">${escapeHtml(rt.lifecycle_state)}</span></td>
                </tr>
              `);
            });
          }
        });

        const slCardsHtml = childSls.length === 0
          ? `<div style="padding:12px;color:var(--text-muted);">No security lists in this VCN.</div>`
          : childSls.map(sl => {
              const sKey = `vcnsl::${sl.id}`;
              const sOpen = isFilteredActive() || expandedSubCards.has(sKey);
              const allRules = [
                ...(sl.ingress_rules || []).map(r => ({ ...r, direction: "INGRESS" })),
                ...(sl.egress_rules || []).map(r => ({ ...r, direction: "EGRESS" }))
              ];
              return `
                <div class="sub-group-card ${sOpen ? "expanded" : ""}">
                  <button type="button" class="sub-group-header" onclick="toggleSubCard('${escapeAttr(sKey)}')">
                    <div class="vcn-group-left">
                      ${chevronSvg()}
                      <span class="color-pill pill-sec">Security List</span>
                      <span>${escapeHtml(sl.display_name)}</span>
                    </div>
                    <div class="vcn-group-right">
                      <span class="color-pill pill-subnet">${(sl.ingress_rules || []).length} Ingress</span>
                      <span class="color-pill pill-neutral">${(sl.egress_rules || []).length} Egress</span>
                      <span class="status-pill status-enabled">${escapeHtml(sl.lifecycle_state)}</span>
                    </div>
                  </button>
                  <div class="sub-group-body">
                    <div class="table-wrap">
                      <table>
                        <thead><tr><th>Direction</th><th>Protocol</th><th>Source / Destination</th><th>Type</th><th>Ports / ICMP</th><th>Stateless</th><th>Description</th></tr></thead>
                        <tbody>
                          ${allRules.length ? allRules.map(r => `
                            <tr>
                              <td><span class="status-pill ${r.direction === "INGRESS" ? "status-enabled" : "status-disabled"}">${escapeHtml(r.direction)}</span></td>
                              <td><span class="color-pill pill-sec">${escapeHtml(r.protocol_name)}</span></td>
                              <td>${escapeHtml(r.source_or_dest)}</td>
                              <td>${escapeHtml(r.source_or_dest_type)}</td>
                              <td>Src: ${escapeHtml(r.source_port_range)} / Dst: ${escapeHtml(r.destination_port_range)}${r.icmp_info ? ` (${escapeHtml(r.icmp_info)})` : ""}</td>
                              <td>${r.is_stateless ? "Yes" : "No"}</td>
                              <td>${escapeHtml(r.description || "-")}</td>
                            </tr>
                          `).join("") : `<tr><td colspan="7">No rules configured.</td></tr>`}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              `;
            }).join("");

        const nsgCardsHtml = childNsgs.length === 0
          ? `<div style="padding:12px;color:var(--text-muted);">No Network Security Groups in this VCN.</div>`
          : childNsgs.map(n => {
              const nKey = `vcnnsg::${n.id}`;
              const nOpen = isFilteredActive() || expandedSubCards.has(nKey);
              const nRules = n.rules || [];
              const nVnics = n.attached_vnics || [];
              return `
                <div class="sub-group-card ${nOpen ? "expanded" : ""}">
                  <button type="button" class="sub-group-header" onclick="toggleSubCard('${escapeAttr(nKey)}')">
                    <div class="vcn-group-left">
                      ${chevronSvg()}
                      <span class="color-pill pill-nsg">NSG</span>
                      <span>${escapeHtml(n.display_name)}</span>
                    </div>
                    <div class="vcn-group-right">
                      <span class="color-pill pill-vcn">${nVnics.length} Attached VNIC(s)</span>
                      <span class="color-pill pill-nsg">${nRules.length} Rule(s)</span>
                      <span class="status-pill status-enabled">${escapeHtml(n.lifecycle_state)}</span>
                    </div>
                  </button>
                  <div class="sub-group-body">
                    <div class="line-stack">
                      ${nVnics.length ? `
                        <div class="table-wrap" style="border:1px solid var(--border-color);border-radius:6px;">
                          <table>
                            <thead><tr><th>Attached VNIC</th><th>Resource</th><th>Private IP</th><th>Public IP</th><th>Subnet</th></tr></thead>
                            <tbody>
                              ${nVnics.map(vn => `
                                <tr>
                                  <td><span class="color-pill pill-vcn">${escapeHtml(vn.vnic_name || vn.vnic_id || "-")}</span></td>
                                  <td>${escapeHtml(vn.resource_type || "Resource")}: ${escapeHtml(vn.resource_name || "-")}</td>
                                  <td><span class="color-pill pill-neutral">${escapeHtml(vn.private_ip || "-")}</span></td>
                                  <td>${vn.public_ip ? `<span class="color-pill pill-gw">${escapeHtml(vn.public_ip)}</span>` : "-"}</td>
                                  <td>${escapeHtml(vn.subnet_name || "-")}</td>
                                </tr>
                              `).join("")}
                            </tbody>
                          </table>
                        </div>
                      ` : ""}
                      <div class="table-wrap">
                        <table>
                          <thead><tr><th>Direction</th><th>Protocol</th><th>Source / Destination</th><th>Type</th><th>Ports / ICMP</th><th>Stateless</th><th>Description</th></tr></thead>
                          <tbody>
                            ${nRules.length ? nRules.map(r => `
                              <tr>
                                <td><span class="status-pill ${r.direction === "INGRESS" ? "status-enabled" : "status-disabled"}">${escapeHtml(r.direction)}</span></td>
                                <td><span class="color-pill pill-nsg">${escapeHtml(r.protocol_name)}</span></td>
                                <td>${escapeHtml(r.source_or_dest)}</td>
                                <td>${escapeHtml(r.source_or_dest_type)}</td>
                                <td>Src: ${escapeHtml(r.source_port_range)} / Dst: ${escapeHtml(r.destination_port_range)}${r.icmp_info ? ` (${escapeHtml(r.icmp_info)})` : ""}</td>
                                <td>${r.is_stateless ? "Yes" : "No"}</td>
                                <td>${escapeHtml(r.description || "-")}</td>
                              </tr>
                            `).join("") : `<tr><td colspan="7">No security rules configured.</td></tr>`}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  </div>
                </div>
              `;
            }).join("");

        return `
          <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-vcn-key="${escapeAttr(groupKey)}">
            <button type="button" class="vcn-group-header" onclick="toggleVcnGroup('${escapeAttr(groupKey)}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                ${ociMonDotHtml(v.id, v.display_name, "VCN")}
                <span class="icon-badge icon-vcn">${vcnIconSvg()}</span>
                <div>
                  <span class="vcn-group-title">${escapeHtml(v.display_name)}</span>
                  ${v.vcn_domain_name || v.dns_label ? `<span class="field-hint" style="margin-left:8px;">(${escapeHtml(v.vcn_domain_name || v.dns_label)})</span>` : ""}
                </div>
                <span class="color-pill pill-vcn">${cidrs.map(escapeHtml).join(", ")}</span>
              </div>
              <div class="vcn-group-right">
                <span class="color-pill pill-subnet">${childSubnets.length} Subnet(s)</span>
                <span class="color-pill pill-rt">${childRts.length} RT</span>
                <span class="color-pill pill-sec">${childSls.length} SL</span>
                <span class="color-pill pill-nsg">${childNsgs.length} NSG</span>
                <span class="color-pill pill-gw">${childGws.length} GW</span>
                <span class="color-pill pill-comp">${escapeHtml(v.compartment_name)}</span>
                <span class="color-pill pill-neutral">${escapeHtml(v.region)}</span>
                <span class="status-pill status-enabled">${escapeHtml(v.lifecycle_state)}</span>
              </div>
            </button>
            <div class="vcn-group-body">
              ${(() => {
                const curVTab = vcnInnerTab[v.id] || "details";
                const vTabBtn = (tId, label, cnt) => `<button type="button" class="inner-tab ${curVTab === tId ? "active" : ""}" onclick="setVcnInnerTab('${escapeAttr(v.id)}', '${tId}')">${tabIconSvg(tId)}<span>${label}</span>${cnt !== null ? ` <span class="tab-count">${cnt}</span>` : ""}</button>`;
                let vPanelHtml = "";
                if (curVTab === "details") {
                  vPanelHtml = `
                    <div class="line-section inst-card-net">
                      <div class="line-section-head">
                        <span style="color:var(--vcn-accent);">VCN Details &amp; Default Resources</span>
                        <span class="color-pill pill-vcn">${cidrs.map(escapeHtml).join(", ")}</span>
                      </div>
                      <div class="table-wrap">
                        <table>
                          <thead>
                            <tr>
                              <th>VCN Name</th>
                              <th>IPv4 CIDR(s)</th>
                              <th>IPv6 CIDR(s)</th>
                              <th>DNS Label</th>
                              <th>Domain Name</th>
                              <th>Default Route Table</th>
                              <th>Default Security List</th>
                              <th>Compartment</th>
                              <th>Created</th>
                            </tr>
                          </thead>
                          <tbody>
                            <tr>
                              <td>${escapeHtml(v.display_name)}</td>
                              <td>${cidrs.map(c => `<span class="color-pill pill-vcn">${escapeHtml(c)}</span>`).join(" ")}</td>
                              <td>${ipv6Cidrs.length ? ipv6Cidrs.map(escapeHtml).join(", ") : "-"}</td>
                              <td>${escapeHtml(v.dns_label || "-")}</td>
                              <td>${escapeHtml(v.vcn_domain_name || "-")}</td>
                              <td><span class="color-pill pill-rt">${escapeHtml(defRtObj ? defRtObj.display_name : "-")}</span></td>
                              <td><span class="color-pill pill-sec">${escapeHtml(defSlObj ? defSlObj.display_name : "-")}</span></td>
                              <td><span class="color-pill pill-comp">${escapeHtml(v.compartment_name)}</span></td>
                              <td>${escapeHtml(formatUtc(v.time_created))}</td>
                            </tr>
                          </tbody>
                        </table>
                      </div>
                    </div>`;
                } else if (curVTab === "subnets") {
                  vPanelHtml = `
                    <div class="line-section inst-card-image">
                      <div class="line-section-head">
                        <span style="color:var(--subnet-accent);">Subnets</span>
                        <span class="color-pill pill-subnet">${childSubnets.length} Subnet(s)</span>
                      </div>
                      <div class="table-wrap">
                        <table>
                          <thead>
                            <tr>
                              <th>Subnet Name</th>
                              <th>CIDR</th>
                              <th>Access</th>
                              <th>AD</th>
                              <th>Router IP</th>
                              <th>Domain Name</th>
                              <th>Route Table</th>
                              <th>Security List(s)</th>
                              <th>State</th>
                            </tr>
                          </thead>
                          <tbody>${subnetRows}</tbody>
                        </table>
                      </div>
                    </div>`;
                } else if (curVTab === "gateways") {
                  vPanelHtml = `
                    <div class="line-section inst-card-place">
                      <div class="line-section-head">
                        <span style="color:var(--gw-accent);">Gateways</span>
                        <span class="color-pill pill-gw">${childGws.length} Gateway(s)</span>
                      </div>
                      <div class="table-wrap">
                        <table>
                          <thead>
                            <tr>
                              <th>Gateway Name</th>
                              <th>Type</th>
                              <th>Traffic / Status</th>
                              <th>Details / Attachments</th>
                              <th>Compartment</th>
                              <th>State</th>
                            </tr>
                          </thead>
                          <tbody>${gwRows}</tbody>
                        </table>
                      </div>
                    </div>`;
                } else if (curVTab === "route_tables") {
                  vPanelHtml = `
                    <div class="line-section inst-card-compute">
                      <div class="line-section-head">
                        <span style="color:var(--rt-accent);">Route Tables &amp; Rules</span>
                        <span class="color-pill pill-rt">${childRts.length} Route Table(s)</span>
                      </div>
                      <div class="table-wrap">
                        <table>
                          <thead>
                            <tr>
                              <th>Route Table</th>
                              <th>Destination</th>
                              <th>Destination Type</th>
                              <th>Target Gateway / Entity</th>
                              <th>Route Type</th>
                              <th>State</th>
                            </tr>
                          </thead>
                          <tbody>${rtRuleRows.length ? rtRuleRows.join("") : `<tr><td colspan="6">No route tables in this VCN.</td></tr>`}</tbody>
                        </table>
                      </div>
                    </div>`;
                } else if (curVTab === "security_lists") {
                  vPanelHtml = `
                    <div class="line-section inst-card-vol">
                      <div class="line-section-head">
                        <span style="color:var(--sec-accent);">Security Lists (Click to expand rules)</span>
                        <span class="color-pill pill-sec">${childSls.length} Security List(s)</span>
                      </div>
                      <div style="padding:10px;"><div class="sub-group-list">${slCardsHtml}</div></div>
                    </div>`;
                } else if (curVTab === "nsgs") {
                  vPanelHtml = `
                    <div class="line-section inst-card-agent">
                      <div class="line-section-head">
                        <span style="color:var(--nsg-accent);">Network Security Groups (Click to expand attached VNICs &amp; rules)</span>
                        <span class="color-pill pill-nsg">${childNsgs.length} NSG(s)</span>
                      </div>
                      <div style="padding:10px;"><div class="sub-group-list">${nsgCardsHtml}</div></div>
                    </div>`;
                } else if (curVTab === "dns_resolver") {
                  vPanelHtml = `<div data-vcn-dns-body="${escapeAttr(v.id)}">${renderVcnDnsResolverPanel(v)}</div>`;
                }
                const dnsRes = v.dns_resolver;
                const dnsCount = dnsRes ? ((dnsRes.rules || []).length + (dnsRes.associated_private_views || []).length + (dnsRes.endpoints || []).length) : 0;
                return `
                  <div class="inner-tabs">
                    ${vTabBtn("details", "VCN Details", null)}
                    ${vTabBtn("subnets", "Subnets", childSubnets.length)}
                    ${vTabBtn("gateways", "Gateways", childGws.length)}
                    ${vTabBtn("route_tables", "Route Tables", childRts.length)}
                    ${vTabBtn("security_lists", "Security Lists", childSls.length)}
                    ${vTabBtn("nsgs", "Network Security Groups", childNsgs.length)}
                    ${vTabBtn("dns_resolver", "DNS Resolver", dnsCount)}
                  </div>
                  <div class="tab-panel-smooth">${vPanelHtml}</div>
                `;
              })()}
            </div>
          </div>
        `;
      }).join("");

      return `<div class="vcn-group-list">${cards}</div>`;
    }

    function renderSubnetGroupedView() {
      const items = filterResourceList(networkData.subnets, s => `${s.subnet_access} ${s.route_table_name} ${(s.security_list_names || []).join(" ")}`);
      if (items.length === 0) {
        return `<div class="empty-state">No Subnets match the current filter.</div>`;
      }

      const groups = groupItemsByVcn(items);
      const cards = groups.map(g => {
        const isOpen = isFilteredActive() || expandedVcnGroups.has(g.key);
        const rows = g.items.map(s => `
          <tr>
            <td>${ociMonDotHtml(s.id, s.display_name, "Subnet")} ${escapeHtml(s.display_name)}</td>
            <td><span class="color-pill pill-subnet">${escapeHtml(s.cidr_block)}</span></td>
            <td>
              <span class="status-pill ${s.subnet_access === "Public" ? "status-enabled" : "status-disabled"}">
                ${escapeHtml(s.subnet_access)}
              </span>
            </td>
            <td>${escapeHtml(s.availability_domain)}</td>
            <td><span class="color-pill pill-rt">${escapeHtml(s.route_table_name || "-")}</span></td>
            <td>
              <div style="display:flex;gap:4px;flex-wrap:wrap;">
                ${(s.security_list_names || []).length
                  ? s.security_list_names.map(sl => `<span class="color-pill pill-sec">${escapeHtml(sl)}</span>`).join("")
                  : "-"}
              </div>
            </td>
            <td>${escapeHtml(s.compartment_name)}</td>
            <td>${escapeHtml(s.region)}</td>
            <td><span class="status-pill status-enabled">${escapeHtml(s.lifecycle_state)}</span></td>
          </tr>
        `).join("");

        return `
          <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-vcn-key="${escapeAttr(g.key)}">
            <button type="button" class="vcn-group-header" onclick="toggleVcnGroup('${escapeAttr(g.key)}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                <span class="icon-badge icon-vcn">${vcnIconSvg()}</span>
                <span class="vcn-group-title">VCN: ${escapeHtml(g.vcnName)}</span>
                ${g.cidr ? `<span class="color-pill pill-vcn">${escapeHtml(g.cidr)}</span>` : ""}
              </div>
              <div class="vcn-group-right">
                <span class="color-pill pill-subnet">${g.items.length} Subnet(s)</span>
                <span class="color-pill pill-comp">${escapeHtml(g.compartment)}</span>
                <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Subnet Name</th>
                      <th>CIDR</th>
                      <th>Access</th>
                      <th>AD</th>
                      <th>Route Table Name</th>
                      <th>Security List Name</th>
                      <th>Compartment</th>
                      <th>Region</th>
                      <th>State</th>
                    </tr>
                  </thead>
                  <tbody>${rows}</tbody>
                </table>
              </div>
            </div>
          </div>
        `;
      }).join("");

      return `<div class="vcn-group-list">${cards}</div>`;
    }

    function renderRouteTablesGroupedView() {
      const items = filterResourceList(networkData.route_tables, rt =>
        (rt.route_rules || []).map(r => `${r.destination} ${r.network_entity_name}`).join(" ")
      );
      if (items.length === 0) {
        return `<div class="empty-state">No Route Tables match the current filter.</div>`;
      }

      const groups = groupItemsByVcn(items);
      const cards = groups.map(g => {
        const isOpen = isFilteredActive() || expandedVcnGroups.has(g.key);
        const rtCards = g.items.map(rt => {
          const rules = rt.route_rules || [];
          const subKey = `rt::${rt.id}`;
          const subOpen = isFilteredActive() || expandedSubCards.has(subKey);

          const ruleRows = rules.length === 0
            ? `<tr><td colspan="5">No route rules configured in this route table.</td></tr>`
            : rules.map(r => `
                <tr>
                  <td><span class="color-pill pill-rt">${escapeHtml(r.destination)}</span></td>
                  <td>${escapeHtml(r.destination_type)}</td>
                  <td><span class="color-pill pill-gw">${escapeHtml(formatEntityDisplay(r.network_entity_name))}</span></td>
                  <td>${escapeHtml(r.route_type)}</td>
                  <td>${escapeHtml(r.description || "-")}</td>
                </tr>
              `).join("");

          return `
            <div class="sub-group-card ${subOpen ? "expanded" : ""}">
              <button type="button" class="sub-group-header" onclick="toggleSubCard('${escapeAttr(subKey)}')">
                <div class="vcn-group-left">
                  ${chevronSvg()}
                  ${ociMonDotHtml(rt.id, rt.display_name, "Route Table")}
                  <span class="icon-badge icon-rt">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="16 3 21 3 21 8"/><line x1="4" y1="20" x2="21" y2="3"/></svg>
                  </span>
                  <span>${escapeHtml(rt.display_name)}</span>
                </div>
                <div class="vcn-group-right">
                  <span class="color-pill pill-rt">${rules.length} Rule(s)</span>
                  <span class="color-pill pill-comp">${escapeHtml(rt.compartment_name)}</span>
                  <span class="status-pill status-enabled">${escapeHtml(rt.lifecycle_state)}</span>
                </div>
              </button>
              <div class="sub-group-body">
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Destination</th>
                        <th>Destination Type</th>
                        <th>Target Gateway / Entity</th>
                        <th>Route Type</th>
                        <th>Description</th>
                      </tr>
                    </thead>
                    <tbody>${ruleRows}</tbody>
                  </table>
                </div>
              </div>
            </div>
          `;
        }).join("");

        return `
          <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-vcn-key="${escapeAttr(g.key)}">
            <button type="button" class="vcn-group-header" onclick="toggleVcnGroup('${escapeAttr(g.key)}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                <span class="icon-badge icon-vcn">${vcnIconSvg()}</span>
                <span class="vcn-group-title">VCN: ${escapeHtml(g.vcnName)}</span>
                ${g.cidr ? `<span class="color-pill pill-vcn">${escapeHtml(g.cidr)}</span>` : ""}
              </div>
              <div class="vcn-group-right">
                <span class="color-pill pill-rt">${g.items.length} Route Table(s)</span>
                <span class="color-pill pill-comp">${escapeHtml(g.compartment)}</span>
                <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="sub-group-list">${rtCards}</div>
            </div>
          </div>
        `;
      }).join("");

      return `<div class="vcn-group-list">${cards}</div>`;
    }

    function renderSecurityRulesGroupedView() {
      const items = filterResourceList(networkData.security_lists, sl =>
        [...(sl.ingress_rules || []), ...(sl.egress_rules || [])]
          .map(r => `${r.source_or_dest} ${r.protocol_name} ${r.destination_port_range}`)
          .join(" ")
      );
      if (items.length === 0) {
        return `<div class="empty-state">No Security Lists / Rules match the current filter.</div>`;
      }

      const groups = groupItemsByVcn(items);
      const cards = groups.map(g => {
        const isOpen = isFilteredActive() || expandedVcnGroups.has(g.key);
        const slCards = g.items.map(sl => {
          const ingress = sl.ingress_rules || [];
          const egress = sl.egress_rules || [];
          const allRules = [...ingress, ...egress];
          const subKey = `sl::${sl.id}`;
          const subOpen = isFilteredActive() || expandedSubCards.has(subKey);

          const ruleRows = allRules.length === 0
            ? `<tr><td colspan="7">No security rules configured in this Security List.</td></tr>`
            : allRules.map(r => `
                <tr>
                  <td><span class="status-pill ${r.direction === "INGRESS" ? "status-enabled" : "status-disabled"}">${escapeHtml(r.direction)}</span></td>
                  <td><span class="color-pill pill-sec">${escapeHtml(r.protocol_name)}</span></td>
                  <td>${escapeHtml(r.source_or_dest)}</td>
                  <td>${escapeHtml(r.source_or_dest_type)}</td>
                  <td>Src: ${escapeHtml(r.source_port_range)} / Dst: ${escapeHtml(r.destination_port_range)}${r.icmp_info ? ` (${escapeHtml(r.icmp_info)})` : ""}</td>
                  <td>${r.is_stateless ? "Yes" : "No"}</td>
                  <td>${escapeHtml(r.description || "-")}</td>
                </tr>
              `).join("");

          return `
            <div class="sub-group-card ${subOpen ? "expanded" : ""}">
              <button type="button" class="sub-group-header" onclick="toggleSubCard('${escapeAttr(subKey)}')">
                <div class="vcn-group-left">
                  ${chevronSvg()}
                  ${ociMonDotHtml(sl.id, sl.display_name, "Security List")}
                  <span class="icon-badge icon-sec">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                  </span>
                  <span>${escapeHtml(sl.display_name)}</span>
                </div>
                <div class="vcn-group-right">
                  <span class="color-pill pill-sec">Ingress: ${ingress.length} | Egress: ${egress.length}</span>
                  <span class="color-pill pill-comp">${escapeHtml(sl.compartment_name)}</span>
                  <span class="status-pill status-enabled">${escapeHtml(sl.lifecycle_state)}</span>
                </div>
              </button>
              <div class="sub-group-body">
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Direction</th>
                        <th>Protocol</th>
                        <th>Source / Destination</th>
                        <th>Type</th>
                        <th>Ports / ICMP</th>
                        <th>Stateless</th>
                        <th>Description</th>
                      </tr>
                    </thead>
                    <tbody>${ruleRows}</tbody>
                  </table>
                </div>
              </div>
            </div>
          `;
        }).join("");

        return `
          <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-vcn-key="${escapeAttr(g.key)}">
            <button type="button" class="vcn-group-header" onclick="toggleVcnGroup('${escapeAttr(g.key)}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                <span class="icon-badge icon-vcn">${vcnIconSvg()}</span>
                <span class="vcn-group-title">VCN: ${escapeHtml(g.vcnName)}</span>
                ${g.cidr ? `<span class="color-pill pill-vcn">${escapeHtml(g.cidr)}</span>` : ""}
              </div>
              <div class="vcn-group-right">
                <span class="color-pill pill-sec">${g.items.length} Security List(s)</span>
                <span class="color-pill pill-comp">${escapeHtml(g.compartment)}</span>
                <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="sub-group-list">${slCards}</div>
            </div>
          </div>
        `;
      }).join("");

      return `<div class="vcn-group-list">${cards}</div>`;
    }

    function renderNsgGroupedView() {
      const items = filterResourceList(networkData.nsgs, n =>
        (n.rules || []).map(r => `${r.source_or_dest} ${r.protocol_name} ${r.destination_port_range}`).join(" ")
      );
      if (items.length === 0) {
        return `<div class="empty-state">No Network Security Groups (NSGs) match the current filter.</div>`;
      }

      const groups = groupItemsByVcn(items);
      const cards = groups.map(g => {
        const isOpen = isFilteredActive() || expandedVcnGroups.has(g.key);
        const nsgCards = g.items.map(n => {
          const rules = n.rules || [];
          const attachedVnics = n.attached_vnics || [];
          const subKey = `nsg::${n.id}`;
          const subOpen = isFilteredActive() || expandedSubCards.has(subKey);

          const vnicAttachRows = attachedVnics.length === 0
            ? `<tr><td colspan="7">No VNICs currently attached to this NSG.</td></tr>`
            : attachedVnics.map(v => `
                <tr>
                  <td><span class="color-pill pill-vcn">${escapeHtml(v.vnic_name || v.vnic_id || "-")}</span></td>
                  <td>${escapeHtml(v.resource_type || "Resource")}: <span class="color-pill pill-rt">${escapeHtml(v.resource_name || "-")}</span></td>
                  <td><span class="color-pill pill-neutral">${escapeHtml(v.private_ip || "-")}</span></td>
                  <td>${v.public_ip ? `<span class="color-pill pill-gw">${escapeHtml(v.public_ip)}</span>` : "-"}</td>
                  <td><span class="color-pill pill-subnet">${escapeHtml(v.subnet_name || "-")}</span></td>
                  <td>${v.is_primary ? `<span class="color-pill pill-vcn">Primary</span>` : "Secondary"}</td>
                  <td>${escapeHtml(formatUtc(v.time_associated))}</td>
                </tr>
              `).join("");

          const ruleRows = rules.length === 0
            ? `<tr><td colspan="7">No security rules configured in this NSG.</td></tr>`
            : rules.map(r => `
                <tr>
                  <td><span class="status-pill ${r.direction === "INGRESS" ? "status-enabled" : "status-disabled"}">${escapeHtml(r.direction)}</span></td>
                  <td><span class="color-pill pill-nsg">${escapeHtml(r.protocol_name)}</span></td>
                  <td>${escapeHtml(r.source_or_dest)}</td>
                  <td>${escapeHtml(r.source_or_dest_type)}</td>
                  <td>Src: ${escapeHtml(r.source_port_range)} / Dst: ${escapeHtml(r.destination_port_range)}${r.icmp_info ? ` (${escapeHtml(r.icmp_info)})` : ""}</td>
                  <td>${r.is_stateless ? "Yes" : "No"}</td>
                  <td>${escapeHtml(r.description || "-")}</td>
                </tr>
              `).join("");

          return `
            <div class="sub-group-card ${subOpen ? "expanded" : ""}">
              <button type="button" class="sub-group-header" onclick="toggleSubCard('${escapeAttr(subKey)}')">
                <div class="vcn-group-left">
                  ${chevronSvg()}
                  ${ociMonDotHtml(n.id, n.display_name, "NSG")}
                  <span class="icon-badge icon-nsg">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                  </span>
                  <span>${escapeHtml(n.display_name)}</span>
                </div>
                <div class="vcn-group-right">
                  <span class="color-pill pill-vcn">${attachedVnics.length} Attached VNIC(s)</span>
                  <span class="color-pill pill-nsg">${rules.length} Rule(s)</span>
                  <span class="color-pill pill-comp">${escapeHtml(n.compartment_name)}</span>
                  <span class="status-pill status-enabled">${escapeHtml(n.lifecycle_state)}</span>
                </div>
              </button>
              <div class="sub-group-body">
                <div class="line-stack">
                  <div class="line-section inst-card-net">
                    <div class="line-section-head">
                      <span style="color:var(--vcn-accent);">Attached VNICs &amp; IP Addresses</span>
                      <span class="color-pill pill-vcn">${attachedVnics.length} VNIC(s)</span>
                    </div>
                    <div class="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Attached VNIC Name</th>
                            <th>Resource</th>
                            <th>Private IP</th>
                            <th>Public IP</th>
                            <th>Subnet</th>
                            <th>Role</th>
                            <th>Associated Time</th>
                          </tr>
                        </thead>
                        <tbody>${vnicAttachRows}</tbody>
                      </table>
                    </div>
                  </div>
                  <div class="line-section inst-card-vol">
                    <div class="line-section-head">
                      <span style="color:var(--nsg-accent);">NSG Security Rules</span>
                      <span class="color-pill pill-nsg">${rules.length} Rule(s)</span>
                    </div>
                    <div class="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Direction</th>
                            <th>Protocol</th>
                            <th>Source / Destination</th>
                            <th>Type</th>
                            <th>Ports / ICMP</th>
                            <th>Stateless</th>
                            <th>Description</th>
                          </tr>
                        </thead>
                        <tbody>${ruleRows}</tbody>
                      </table>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          `;
        }).join("");

        return `
          <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-vcn-key="${escapeAttr(g.key)}">
            <button type="button" class="vcn-group-header" onclick="toggleVcnGroup('${escapeAttr(g.key)}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                <span class="icon-badge icon-vcn">${vcnIconSvg()}</span>
                <span class="vcn-group-title">VCN: ${escapeHtml(g.vcnName)}</span>
                ${g.cidr ? `<span class="color-pill pill-vcn">${escapeHtml(g.cidr)}</span>` : ""}
              </div>
              <div class="vcn-group-right">
                <span class="color-pill pill-nsg">${g.items.length} NSG(s)</span>
                <span class="color-pill pill-comp">${escapeHtml(g.compartment)}</span>
                <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="sub-group-list">${nsgCards}</div>
            </div>
          </div>
        `;
      }).join("");

      return `<div class="vcn-group-list">${cards}</div>`;
    }

    function renderGatewaysGroupedView() {
      const allItems = filterResourceList(networkData.gateways, g => `${g.gateway_type} ${g.nat_ip} ${(g.services || []).join(" ")} ${g.peering_status}`);
      const items = gatewayTypeFilter === "ALL" ? allItems : allItems.filter(g => g.gateway_type === gatewayTypeFilter);

      if (items.length === 0) {
        return `<div class="empty-state">No Gateways match the current filter.</div>`;
      }

      const groups = groupItemsByVcn(items);
      const cards = groups.map(g => {
        const isOpen = isFilteredActive() || gatewayTypeFilter !== "ALL" || expandedVcnGroups.has(g.key);
        const rows = g.items.map(gw => {
          let details = "-";
          if (gw.gateway_type === "Internet Gateway") {
            details = `Traffic Enabled: ${gw.is_enabled ? "Yes" : "No"}`;
          } else if (gw.gateway_type === "NAT Gateway") {
            details = `NAT IP: ${gw.nat_ip || "-"} | Block Traffic: ${gw.block_traffic ? "Yes" : "No"}`;
          } else if (gw.gateway_type === "Service Gateway") {
            details = `Services: ${(gw.services || []).join(", ") || "None"} | Block Traffic: ${gw.block_traffic ? "Yes" : "No"}`;
          } else if (gw.gateway_type === "DRG") {
            const atts = gw.attachments || [];
            const thisVcnAtt = (g.vcnId && g.vcnId !== "-")
              ? atts.find(a => a.vcn_id === g.vcnId || a.network_id === g.vcnId)
              : null;
            if (thisVcnAtt) {
              details = `Attachment: ${thisVcnAtt.display_name || g.vcnName} (${thisVcnAtt.lifecycle_state || "ATTACHED"})`;
            } else {
              details = atts.length ? `${atts.length} Attachment(s)` : "No attachments";
            }
          } else if (gw.gateway_type === "Local Peering Gateway") {
            details = `Peering: ${gw.peering_status || "-"} ${gw.peer_advertised_cidr ? `| Peer CIDR: ${gw.peer_advertised_cidr}` : ""}`;
          }

          return `
            <tr>
              <td>${ociMonDotHtml(gw.id, gw.display_name, "Gateway")} ${escapeHtml(gw.display_name)}</td>
              <td><span class="color-pill pill-gw">${escapeHtml(gw.gateway_type)}</span></td>
              <td>${escapeHtml(details)}</td>
              <td>${escapeHtml(gw.compartment_name)}</td>
              <td>${escapeHtml(gw.region)}</td>
              <td><span class="status-pill status-enabled">${escapeHtml(gw.lifecycle_state)}</span></td>
            </tr>
          `;
        }).join("");

        return `
          <div class="vcn-group-card ${isOpen ? "expanded" : ""}" data-vcn-key="${escapeAttr(g.key)}">
            <button type="button" class="vcn-group-header" onclick="toggleVcnGroup('${escapeAttr(g.key)}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                <span class="icon-badge icon-vcn">${vcnIconSvg()}</span>
                <span class="vcn-group-title">VCN: ${escapeHtml(g.vcnName)}</span>
                ${g.cidr ? `<span class="color-pill pill-vcn">${escapeHtml(g.cidr)}</span>` : ""}
              </div>
              <div class="vcn-group-right">
                <span class="color-pill pill-gw">${g.items.length} Gateway(s)</span>
                <span class="color-pill pill-comp">${escapeHtml(g.compartment)}</span>
                <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Gateway Name</th>
                      <th>Type</th>
                      <th>Configuration Details</th>
                      <th>Compartment</th>
                      <th>Region</th>
                      <th>State</th>
                    </tr>
                  </thead>
                  <tbody>${rows}</tbody>
                </table>
              </div>
            </div>
          </div>
        `;
      }).join("");

      return `<div class="vcn-group-list">${cards}</div>`;
    }

