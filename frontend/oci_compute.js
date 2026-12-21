// Extracted OCI UI module: oci_compute.js
    // ==================== INSTANCES / COMPUTE MODULE ====================
    function isInstFilteredActive() {
      return instComponentFilter !== "ALL" ||
        instCompartmentFilter !== "ALL" ||
        instStateFilter !== "ALL" ||
        instSearchFilter.trim() !== "";
    }

    function toggleInstGroup(key) {
      if (expandedInstGroups.has(key)) expandedInstGroups.delete(key);
      else expandedInstGroups.add(key);
      renderInstancesBodyOnly(false);
    }

    function toggleInstItem(key) {
      const isOpen = expandedInstItems.has(key);
      if (isOpen) expandedInstItems.delete(key);
      else expandedInstItems.add(key);
      const card = Array.from(document.querySelectorAll(".inst-flat-card")).find(el => el.getAttribute("data-inst-item") === key);
      if (card) {
        card.classList.toggle("expanded", !isOpen);
        if (!isOpen) {
          card.classList.add("just-expanded");
          setTimeout(() => card.classList.remove("just-expanded"), 220);
        }
        return;
      }
      renderInstancesBodyOnly(false);
    }

    function expandAllInstGroups() {
      document.querySelectorAll(".inst-group-card").forEach(el => {
        const k = el.getAttribute("data-inst-group");
        if (k) expandedInstGroups.add(k);
      });
      document.querySelectorAll(".inst-flat-card").forEach(el => {
        const k = el.getAttribute("data-inst-item");
        if (k) expandedInstItems.add(k);
      });
      renderInstancesBodyOnly(false);
    }

    function collapseAllInstGroups() {
      expandedInstGroups.clear();
      expandedInstItems.clear();
      renderInstancesBodyOnly(false);
    }

    function renderInstancesModule(container, stageClass) {
      const syncInfo = computeData.sync_info || {};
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
            <div class="sync-controls" id="instSyncControlsBar"></div>
          </div>
          <div class="net-tabs" id="instTabsBar"></div>
          <div class="tab-toolbar" id="instFilterToolbar"></div>
          <div id="instTabBody" style="flex:1;display:flex;flex-direction:column;"></div>
        </div>
      `;

      renderInstancesControlsAndBody(false);
    }

    function getInstRawDatasetForTab() {
      const map = {
        instances: computeData.instances || [],
        maintenance: computeData.maintenance_events || [],
        dedicated_hosts: computeData.dedicated_hosts || [],
        instance_configs: computeData.instance_configs || [],
        instance_pools: computeData.instance_pools || [],
        autoscaling: computeData.autoscaling_configs || [],
        capacity_reservations: computeData.capacity_reservations || [],
        custom_images: computeData.custom_images || [],
        reserved_public_ips: computeData.reserved_public_ips || []
      };
      return map[activeInstTab] || [];
    }

    function renderInstancesControlsAndBody(animateBody) {
      const summary = computeData.summary || {};

      const controlsEl = document.getElementById("instSyncControlsBar");
      if (controlsEl) {
        const tenancyOpts = [
          { value: "ALL", label: "All Tenancies", color: "#64748b" },
          ...ociTenancies.map(t => ({ value: t.id, label: t.tenancy_name || "Tenancy", color: "#c74634" }))
        ];
        const allItems = [
          ...(computeData.instances || []),
          ...(computeData.dedicated_hosts || []),
          ...(computeData.custom_images || [])
        ];
        const allRegions = Array.from(new Set(allItems.map(x => x.region).filter(Boolean))).sort();
        const regionOpts = [
          { value: "ALL", label: "All Regions", color: "#64748b" },
          ...allRegions.map(r => ({ value: r, label: r, color: "#0ea5e9" }))
        ];

        const instAllRegs = getOciTenancyRegions(instTenancyFilter, computeData.instances || []);
        const instRegionOpts = [
          { value: "ALL", label: "All Regions", color: "#64748b" },
          ...instAllRegs.map(r => ({ value: r, label: r, color: "#0ea5e9" }))
        ];

        controlsEl.innerHTML = `
          ${buildGraphicDropdown("instTenancy", "inst_tenancy", instTenancyFilter, tenancyOpts, "#c74634")}
          ${instTenancyFilter !== "ALL" ? buildGraphicDropdown("instRegion", "inst_region", instRegionFilter, instRegionOpts, "#0ea5e9") : ""}
          <input type="text" class="filter-input" id="instSearchBox" placeholder="Search name, shape, IP..." value="${escapeHtml(instSearchFilter)}" oninput="instSearchFilter=this.value; renderInstancesBodyOnly(false);" />
          <button type="button" class="btn-primary" onclick="syncInstancesNow()" ${isInstSyncing ? "disabled" : ""}>
            ${isInstSyncing ? "Syncing Instances..." : "Sync Instances"}
          </button>
        `;
      }

      const tabsEl = document.getElementById("instTabsBar");
      if (tabsEl) {
        const countMap = {
          instances: summary.instances || 0,
          maintenance: summary.maintenance_events || 0,
          dedicated_hosts: summary.dedicated_hosts || 0,
          instance_configs: summary.instance_configs || 0,
          instance_pools: summary.instance_pools || 0,
          autoscaling: summary.autoscaling_configs || 0,
          capacity_reservations: summary.capacity_reservations || 0,
          custom_images: summary.custom_images || 0,
          reserved_public_ips: summary.reserved_public_ips ?? (computeData.reserved_public_ips || []).length
        };
        tabsEl.innerHTML = INSTANCE_TABS.map(tab => `
          <button type="button" class="net-tab ${activeInstTab === tab.id ? "active" : ""}" data-tab="${tab.id}" onclick="setInstTab('${tab.id}')">
            ${tabIconSvg(tab.id)}<span>${escapeHtml(tab.label)}</span>
            <span class="tab-count">${countMap[tab.id] || 0}</span>
          </button>
        `).join("");
      }

      const toolbarEl = document.getElementById("instFilterToolbar");
      if (toolbarEl) {
        if (ociTenancies.length === 0) {
          toolbarEl.innerHTML = "";
        } else {
          const tabItems = getInstRawDatasetForTab().filter(x => {
            if (instTenancyFilter !== "ALL" && x.tenancy_id !== instTenancyFilter) return false;
            if (instRegionFilter !== "ALL" && x.region !== instRegionFilter) return false;
            return true;
          });
          const comps = Array.from(new Set(tabItems.map(x => x.compartment_name).filter(Boolean))).sort();
          const compOpts = [
            { value: "ALL", label: "All Compartments", color: "var(--comp-accent)" },
            ...comps.map(c => ({ value: c, label: c, color: "var(--comp-accent)" }))
          ];

          const vcns = activeInstTab === "instances"
            ? Array.from(new Set(tabItems.map(x => x.vcn_name).filter(v => v && v !== "-"))).sort()
            : [];
          const vcnOpts = [
            { value: "ALL", label: "All VCNs", color: "var(--vcn-accent)" },
            ...vcns.map(v => ({ value: v, label: v, color: "var(--vcn-accent)" }))
          ];

          const states = Array.from(new Set(tabItems.map(x => x.lifecycle_state).filter(Boolean))).sort();
          const stateOpts = [
            { value: "ALL", label: "All States", color: "#16a34a" },
            ...states.map(s => ({ value: s, label: s, color: s === "RUNNING" || s === "ACTIVE" || s === "AVAILABLE" ? "#16a34a" : "#64748b" }))
          ];

          const names = Array.from(new Set(
            tabItems
              .filter(x => (instCompartmentFilter === "ALL" || x.compartment_name === instCompartmentFilter) &&
                           (instVcnFilter === "ALL" || x.vcn_name === instVcnFilter))
              .map(x => x.display_name)
              .filter(Boolean)
          )).sort();
          const nameOpts = [
            { value: "ALL", label: `All ${INSTANCE_TABS.find(t => t.id === activeInstTab)?.label || "Items"}`, color: "var(--vcn-accent)" },
            ...names.map(n => ({ value: n, label: n, color: "var(--vcn-accent)" }))
          ];

          const instSubnets = Array.from(new Set(
            tabItems
              .filter(x => (instCompartmentFilter === "ALL" || x.compartment_name === instCompartmentFilter) &&
                           (instVcnFilter === "ALL" || x.vcn_name === instVcnFilter))
              .map(x => x.subnet_name)
              .filter(s => s && s !== "-")
          )).sort();
          const instSubnetOpts = [
            { value: "ALL", label: "All Subnets", color: "var(--subnet-accent)" },
            ...instSubnets.map(s => ({ value: s, label: s, color: "var(--subnet-accent)" }))
          ];

          toolbarEl.innerHTML = `
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              ${comps.length > 1 ? buildGraphicDropdown("instComp", "inst_compartment", instCompartmentFilter, compOpts, "var(--comp-accent)") : ""}
              ${activeInstTab === "instances" ? buildGraphicDropdown("instVcn", "inst_vcn", instVcnFilter, vcnOpts, "var(--vcn-accent)") : ""}
              ${activeInstTab === "instances" ? buildGraphicDropdown("instSubnet", "inst_subnet", instSubnetFilter, instSubnetOpts, "var(--subnet-accent)") : ""}
              ${names.length > 1 ? buildGraphicDropdown("instName", "inst_component", instComponentFilter, nameOpts, "var(--vcn-accent)") : ""}
              ${states.length > 1 ? buildGraphicDropdown("instState", "inst_state", instStateFilter, stateOpts, "#16a34a") : ""}
            </div>
            ${activeInstTab === "reserved_public_ips" ? "" : `<div style="display:flex;align-items:center;gap:6px;">
              <button type="button" class="btn-secondary" onclick="expandAllInstGroups()">Expand All</button>
              <button type="button" class="btn-secondary" onclick="collapseAllInstGroups()">Collapse All</button>
            </div>`}
          `;
        }
      }

      renderInstancesBodyOnly(animateBody);
    }

    function filterInstList(items, extraSearchFn) {
      const q = instSearchFilter.trim().toLowerCase();
      return (items || []).filter(item => {
        if (instTenancyFilter !== "ALL" && item.tenancy_id !== instTenancyFilter) return false;
        if (instRegionFilter !== "ALL" && item.region !== instRegionFilter) return false;
        if (instCompartmentFilter !== "ALL" && item.compartment_name !== instCompartmentFilter) return false;
        if (activeInstTab === "instances" && instVcnFilter !== "ALL" && item.vcn_name !== instVcnFilter) return false;
        if (activeInstTab === "instances" && instSubnetFilter !== "ALL" && item.subnet_name !== instSubnetFilter) return false;
        if (instStateFilter !== "ALL" && item.lifecycle_state !== instStateFilter) return false;
        if (instComponentFilter !== "ALL" && item.display_name !== instComponentFilter) return false;
        if (!q) return true;
        const txt = [
          item.display_name,
          item.shape,
          item.compartment_name,
          item.region,
          item.lifecycle_state,
          extraSearchFn ? extraSearchFn(item) : ""
        ].join(" ").toLowerCase();
        return txt.includes(q);
      });
    }

    function groupInstByCompartment(items) {
      const map = new Map();
      items.forEach(item => {
        const comp = item.compartment_name || "Default Compartment";
        const key = `${activeInstTab}::${comp}::${item.region || ""}`;
        if (!map.has(key)) {
          map.set(key, {
            key,
            compartment: comp,
            region: item.region || "-",
            tenancy: item.tenancy_name || "-",
            items: []
          });
        }
        map.get(key).items.push(item);
      });
      return Array.from(map.values());
    }

    function statePillHtml(state) {
      const s = state || "-";
      const isGood = ["RUNNING", "AVAILABLE", "ACTIVE", "SUCCEEDED", "ATTACHED", "ENABLED"].includes(s);
      const cls = isGood ? "status-enabled" : "status-disabled";
      return `<span class="status-pill ${cls}">${escapeHtml(s)}</span>`;
    }

    function renderInstancesBodyOnly(animate = false) {
      const target = document.getElementById("instTabBody");
      if (!target) return;
      const animClass = animate ? "animate-stage" : "";

      if (ociTenancies.length === 0) {
        target.innerHTML = `
          <div class="empty-state ${animClass}">
            No Oracle Cloud tenancy onboarded yet.<br/>
            Go to Settings or click the Oracle Cloud logo above to authenticate a tenancy, then sync live compute resources.
          </div>
        `;
        return;
      }

      let html = "";
      if (activeInstTab === "instances") html = renderComputeInstancesView();
      else if (activeInstTab === "maintenance") html = renderInstanceMaintenanceView();
      else if (activeInstTab === "dedicated_hosts") html = renderDedicatedHostsView();
      else if (activeInstTab === "instance_configs") html = renderInstanceConfigsView();
      else if (activeInstTab === "instance_pools") html = renderInstancePoolsView();
      else if (activeInstTab === "autoscaling") html = renderAutoscalingView();
      else if (activeInstTab === "capacity_reservations") html = renderCapacityReservationsView();
      else if (activeInstTab === "custom_images") html = renderCustomImagesView();
      else if (activeInstTab === "reserved_public_ips") html = renderReservedPublicIpsView();

      target.innerHTML = `<div class="${animClass}">${html}</div>`;
    }

    function renderComputeInstancesView() {
      const items = filterInstList(computeData.instances, i =>
        `${i.operating_system} ${i.image_name} ${i.vcn_name} ${i.subnet_name} ${i.availability_domain} ${(i.vnics || []).map(v => `${v.private_ip} ${v.public_ip} ${v.vcn_name} ${v.subnet_name}`).join(" ")}`
      );
      if (items.length === 0) {
        return `<div class="empty-state">No compute instances found for the current filter. Click Sync Now to fetch from Oracle Cloud.</div>`;
      }

      const cards = items.map(inst => {
        const itemKey = `inst::${inst.id}`;
        const iOpen = expandedInstItems.has(itemKey);
        const vnics = inst.vnics || [];
        const vols = inst.volumes || [];
        const primaryVnic = vnics.find(v => v.is_primary) || vnics[0];
        const privIp = primaryVnic ? primaryVnic.private_ip : "-";
        const pubIp = primaryVnic ? primaryVnic.public_ip : "";
        const vcnLabel = inst.vcn_name && inst.vcn_name !== "-" ? inst.vcn_name : (primaryVnic ? primaryVnic.vcn_name : "-");
        const subnetLabel = inst.subnet_name && inst.subnet_name !== "-" ? inst.subnet_name : (primaryVnic ? primaryVnic.subnet_name : "-");
        const hasCpu = inst.cpu_percent !== null && inst.cpu_percent !== undefined;
        const hasMem = inst.memory_percent !== null && inst.memory_percent !== undefined;
        const cpuPct = hasCpu ? Math.max(0, Math.min(100, Number(inst.cpu_percent) || 0)) : 0;
        const memPct = hasMem ? Math.max(0, Math.min(100, Number(inst.memory_percent) || 0)) : 0;
        const cpuColor = !hasCpu ? "#94a3b8" : (cpuPct >= 85 ? "#dc2626" : (cpuPct >= 65 ? "#d97706" : "#0ea5e9"));
        const memColor = !hasMem ? "#94a3b8" : (memPct >= 85 ? "#dc2626" : (memPct >= 65 ? "#d97706" : "#8b5cf6"));

        const vnicRows = vnics.length === 0
          ? `<tr><td colspan="12">No VNICs attached.</td></tr>`
          : vnics.map(v => `
              <tr>
                <td>${escapeHtml(v.display_name)} ${v.is_primary ? `<span class="color-pill pill-vcn">Primary</span>` : ""}</td>
                <td><span class="color-pill pill-vcn">${escapeHtml(v.vcn_name || "-")}</span></td>
                <td>
                  <span class="color-pill pill-subnet">${escapeHtml(v.subnet_name || "-")}</span>
                </td>
                <td><span class="color-pill pill-neutral">${escapeHtml(v.private_ip || "-")}</span></td>
                <td>${v.public_ip ? `<span class="color-pill pill-gw">${escapeHtml(v.public_ip)}</span>` : "-"}</td>
                <td><span class="color-pill pill-rt">${escapeHtml(v.route_table_name || "-")}</span></td>
                <td>${(v.security_list_names || []).length ? v.security_list_names.map(sl => `<span class="color-pill pill-sec">${escapeHtml(sl)}</span>`).join(" ") : "-"}</td>
                <td>${(v.nsg_names || []).length ? v.nsg_names.map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") : "-"}</td>
                <td>${escapeHtml(v.hostname || "-")}</td>
                <td>${escapeHtml(v.mac_address || "-")}</td>
                <td>${v.skip_source_dest_check ? "Skipped" : "Checked"}</td>
                <td>${statePillHtml(v.lifecycle_state)}</td>
              </tr>
            `).join("");

        const volRows = vols.length === 0
          ? `<tr><td colspan="10">No volumes attached.</td></tr>`
          : vols.map(vol => `
              <tr>
                <td>${escapeHtml(vol.display_name)}</td>
                <td><span class="color-pill ${vol.kind === "Boot Volume" ? "pill-rt" : "pill-sec"}">${escapeHtml(vol.kind)}</span></td>
                <td><span class="color-pill pill-vcn">${vol.size_in_gbs !== null && vol.size_in_gbs !== undefined ? `${vol.size_in_gbs} GB` : "-"}</span></td>
                <td>${vol.vpus_per_gb !== null && vol.vpus_per_gb !== undefined ? `${vol.vpus_per_gb}${vol.is_auto_tune_enabled ? " (Auto)" : ""}` : "-"}</td>
                <td>${escapeHtml(vol.attachment_name || "-")}</td>
                <td>${escapeHtml(vol.attachment_type)}</td>
                <td>${escapeHtml(vol.device)}</td>
                <td>${vol.is_multipath ? "Multipath" : "Single Path"}${vol.iscsi_login_state && vol.iscsi_login_state !== "-" ? ` (${escapeHtml(vol.iscsi_login_state)})` : ""}</td>
                <td>${vol.in_transit_encryption ? "Encrypted" : "Standard"}${vol.is_read_only ? " | Read-Only" : ""}${vol.is_shareable ? " | Shareable" : ""}</td>
                <td>${statePillHtml(vol.lifecycle_state)}</td>
              </tr>
            `).join("");

        const kvRow = (label, val) => `
          <div class="line-kv-row">
            <span class="line-kv-label">${label}</span>
            <span class="line-kv-val">${val}</span>
          </div>
        `;

        const curITab = instInnerTab[inst.id] || "details";
        const iTabBtn = (tId, label, badge = null) => `<button type="button" class="inner-tab ${curITab === tId ? "active" : ""}" onclick="setInstInnerTab('${escapeAttr(inst.id)}', '${tId}')">${tabIconSvg(tId)}<span>${label}</span>${badge !== null ? ` <span class="tab-count">${badge}</span>` : ""}</button>`;

        const fmtBytes = b => {
          if (b === null || b === undefined) return "-";
          const v = Number(b);
          if (isNaN(v)) return "-";
          if (v >= 1073741824) return `${(v / 1073741824).toFixed(2)} GB`;
          if (v >= 1048576) return `${(v / 1048576).toFixed(2)} MB`;
          if (v >= 1024) return `${(v / 1024).toFixed(1)} KB`;
          return `${Math.round(v)} B`;
        };

        const instNsgRows = [];
        vnics.forEach(v => {
          (v.nsg_names || []).forEach(nsgName => {
            instNsgRows.push(`
              <tr>
                <td><span class="color-pill pill-nsg">${escapeHtml(nsgName)}</span></td>
                <td>${escapeHtml(v.display_name)} ${v.is_primary ? `<span class="color-pill pill-vcn">Primary</span>` : ""}</td>
                <td><span class="color-pill pill-neutral">${escapeHtml(v.private_ip || "-")}</span></td>
                <td>${v.public_ip ? `<span class="color-pill pill-gw">${escapeHtml(v.public_ip)}</span>` : "-"}</td>
                <td>${escapeHtml(v.vcn_name || "-")} / ${escapeHtml(v.subnet_name || "-")}</td>
                <td>${statePillHtml(v.lifecycle_state)}</td>
              </tr>
            `);
          });
        });

        const plugins = inst.agent_plugins || [];
        const wrs = inst.work_requests || [];
        const ccs = inst.console_connections || [];
        const osmh = inst.os_management || {};
        const mm = inst.monitoring_metrics || {};
        const metaItems = inst.metadata_items || [];
        const defTags = inst.defined_tags || {};
        const freeTags = inst.freeform_tags || {};
        const sysTags = inst.system_tags || {};
        const totalTagsCount = Object.values(defTags).reduce((s, ns) => s + Object.keys(ns || {}).length, 0) + Object.keys(freeTags).length + Object.values(sysTags).reduce((s, ns) => s + Object.keys(ns || {}).length, 0);

        let instPanelHtml = "";
        if (curITab === "details") {
          const ipSummary = pubIp
            ? `${escapeHtml(privIp || "-")} <span class="color-pill pill-gw" style="margin-left:6px;">Public: ${escapeHtml(pubIp)}</span>`
            : escapeHtml(privIp || "-");
          const imgOsLabel = `${escapeHtml(inst.image_name || "-")}${inst.operating_system ? ` <span class="color-pill pill-subnet" style="margin-left:6px;">${escapeHtml(inst.operating_system)}</span>` : ""}`;
          const launchLabel = `<span class="color-pill pill-neutral">${escapeHtml(inst.launch_mode || "-")}</span>${inst.firmware && inst.firmware !== "-" ? ` <span style="color:var(--text-muted);margin-left:6px;">(${escapeHtml(inst.firmware)})</span>` : ""}`;
          instPanelHtml = `
            <div class="inst-detail-grid">
              <div class="line-section inst-card-place">
                <div class="line-section-head">
                  <span style="color:var(--comp-accent);">General Information &amp; Placement</span>
                  <span class="color-pill pill-comp">${escapeHtml(inst.region)}</span>
                </div>
                <div class="line-kv-list">
                  ${kvRow("Instance Name", escapeHtml(inst.display_name))}
                  ${kvRow("Lifecycle State", statePillHtml(inst.lifecycle_state))}
                  ${kvRow("Compartment", `<span class="color-pill pill-comp">${escapeHtml(inst.compartment_name)}</span>`)}
                  ${kvRow("Availability Domain", escapeHtml(inst.availability_domain || "-"))}
                  ${kvRow("Fault Domain", escapeHtml(inst.fault_domain || "-"))}
                  ${kvRow("Primary Private / Public IP", ipSummary)}
                  ${kvRow("Created Time", escapeHtml(formatUtc(inst.time_created)))}
                </div>
              </div>

              <div class="line-section inst-card-compute">
                <div class="line-section-head">
                  <span style="color:var(--rt-accent);">Shape, Compute &amp; Image</span>
                  <span class="color-pill pill-rt">${escapeHtml(inst.shape)}</span>
                </div>
                <div class="line-kv-list">
                  ${kvRow("Shape", escapeHtml(inst.shape))}
                  ${kvRow("OCPUs / vCPUs", `${inst.ocpus ?? "-"} OCPU (${inst.vcpus ?? "-"} vCPUs)`)}
                  ${kvRow("Memory", inst.memory_in_gbs !== null && inst.memory_in_gbs !== undefined ? `${inst.memory_in_gbs} GB` : "-")}
                  ${kvRow("Processor", escapeHtml(inst.processor_description || "-"))}
                  ${kvRow("Network Bandwidth", `${inst.networking_bandwidth_in_gbps ? `${inst.networking_bandwidth_in_gbps} Gbps` : "-"} (Max ${inst.max_vnic_attachments ?? "-"} VNICs)`)}
                  ${kvRow("Image / OS", imgOsLabel)}
                  ${kvRow("Launch Mode / Firmware", launchLabel)}
                  ${inst.gpus ? kvRow("GPUs", `${inst.gpus} (${escapeHtml(inst.gpu_description || "-")})`) : ""}
                  ${inst.local_disks ? kvRow("Local NVMe Disks", `${inst.local_disks} (${inst.local_disks_total_size_in_gbs ?? "-"} GB)`) : ""}
                  ${inst.dedicated_host_name ? kvRow("Dedicated VM Host", escapeHtml(inst.dedicated_host_name)) : ""}
                  ${inst.capacity_reservation_name ? kvRow("Capacity Reservation", escapeHtml(inst.capacity_reservation_name)) : ""}
                </div>
              </div>
            </div>`;
        } else if (curITab === "networking") {
          instPanelHtml = `
            <div class="line-stack">
              <div class="line-section inst-card-net">
                <div class="line-section-head">
                  <span style="color:var(--vcn-accent);">Attached VNICs — VCN, Subnet, IPs, Route Table, Security Lists &amp; NSGs</span>
                  <span class="color-pill pill-vcn">${vnics.length} VNIC(s)</span>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>VNIC Name</th>
                        <th>VCN</th>
                        <th>Subnet</th>
                        <th>Private IP</th>
                        <th>Public IP</th>
                        <th>Route Table</th>
                        <th>Security Lists</th>
                        <th>NSGs</th>
                        <th>Hostname</th>
                        <th>MAC</th>
                        <th>Src/Dst</th>
                        <th>State</th>
                      </tr>
                    </thead>
                    <tbody>${vnicRows}</tbody>
                  </table>
                </div>
                ${instNsgRows.length ? `
                  <div style="border-top:1px solid var(--border-color);padding:8px 12px;background:var(--nsg-bg);display:flex;align-items:center;justify-content:space-between;">
                    <span style="color:var(--nsg-accent);font-size:16.7px;">Attached NSGs by VNIC &amp; IP</span>
                    <span class="color-pill pill-nsg">${instNsgRows.length} NSG Attachment(s)</span>
                  </div>
                  <div class="table-wrap">
                    <table>
                      <thead><tr><th>NSG Name</th><th>Attached VNIC</th><th>VNIC Private IP</th><th>VNIC Public IP</th><th>VCN / Subnet</th><th>VNIC State</th></tr></thead>
                      <tbody>${instNsgRows.join("")}</tbody>
                    </table>
                  </div>
                ` : ""}
              </div>
            </div>`;
        } else if (curITab === "storage") {
          const totalVolGb = vols.reduce((sum, v) => sum + (Number(v.size_in_gbs) || 0), 0);
          instPanelHtml = `
            <div class="line-stack">
              <div class="line-section inst-card-vol">
                <div class="line-section-head">
                  <span style="color:var(--sec-accent);">Storage — Boot &amp; Attached Block Volumes</span>
                  <span class="color-pill pill-sec">${vols.length} Volume(s) · ${totalVolGb} GB Total</span>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Volume Name</th>
                        <th>Kind</th>
                        <th>Size (GB)</th>
                        <th>VPUs / GB</th>
                        <th>Attachment Name</th>
                        <th>Attachment Type</th>
                        <th>Device</th>
                        <th>Path / iSCSI</th>
                        <th>Options</th>
                        <th>State</th>
                      </tr>
                    </thead>
                    <tbody>${volRows}</tbody>
                  </table>
                </div>
              </div>
              ${inst.local_disks ? `
                <div class="line-section inst-card-compute">
                  <div class="line-section-head">
                    <span style="color:var(--rt-accent);">Local NVMe Storage</span>
                    <span class="color-pill pill-rt">${inst.local_disks} Disk(s)</span>
                  </div>
                  <div class="line-kv-list">
                    ${kvRow("Local Disks Count", `${inst.local_disks}`)}
                    ${kvRow("Total Local NVMe Size", `${inst.local_disks_total_size_in_gbs ?? "-"} GB`)}
                    ${kvRow("Description", escapeHtml(inst.local_disk_description || "-"))}
                  </div>
                </div>
              ` : ""}
            </div>`;
        } else if (curITab === "security") {
          const secPluginNames = ["Cloud Guard Workload Protection", "Vulnerability Scanning", "Bastion", "Compute Instance Run Command"];
          const secPlugins = plugins.filter(p => secPluginNames.includes(p.name));
          instPanelHtml = `
            <div class="line-stack">
              <div class="inst-detail-grid" style="grid-template-columns:repeat(auto-fit,minmax(420px,1fr));">
                <div class="line-section inst-card-agent">
                  <div class="line-section-head">
                    <span style="color:var(--nsg-accent);">Shielded Instance, Platform &amp; Transport Security</span>
                    <span class="color-pill pill-nsg">${escapeHtml(inst.platform_type || "Standard VM")}</span>
                  </div>
                  <div class="line-kv-list">
                    ${kvRow("Platform Config Type", escapeHtml(inst.platform_type || "Default (Not Shielded)"))}
                    ${kvRow("Secure Boot", `<span class="status-pill ${inst.secure_boot_enabled ? "status-enabled" : "status-disabled"}">${inst.secure_boot_enabled ? "Enabled" : "Disabled"}</span>`)}
                    ${kvRow("Trusted Platform Module (TPM)", `<span class="status-pill ${inst.tpm_enabled ? "status-enabled" : "status-disabled"}">${inst.tpm_enabled ? "Enabled" : "Disabled"}</span>`)}
                    ${kvRow("Measured Boot", `<span class="status-pill ${inst.measured_boot_enabled ? "status-enabled" : "status-disabled"}">${inst.measured_boot_enabled ? "Enabled" : "Disabled"}</span>`)}
                    ${kvRow("Memory Encryption", `<span class="status-pill ${inst.memory_encryption_enabled ? "status-enabled" : "status-disabled"}">${inst.memory_encryption_enabled ? "Enabled" : "Disabled"}</span>`)}
                    ${kvRow("Legacy IMDSv1 Endpoints", `<span class="status-pill ${inst.legacy_imds_disabled ? "status-enabled" : "status-disabled"}">${inst.legacy_imds_disabled ? "Disabled (IMDSv2 Enforced)" : "Allowed"}</span>`)}
                    ${kvRow("PV Volume In-Transit Encryption", `<span class="status-pill ${inst.pv_encryption_in_transit ? "status-enabled" : "status-disabled"}">${inst.pv_encryption_in_transit ? "Enabled" : "Disabled"}</span>`)}
                  </div>
                </div>

                <div class="line-section inst-card-vol">
                  <div class="line-section-head">
                    <span style="color:var(--sec-accent);">Cloud Guard, Vulnerability &amp; Access Plugins</span>
                    <span class="color-pill pill-sec">${secPlugins.length} Plugin(s)</span>
                  </div>
                  <div class="table-wrap">
                    <table>
                      <thead><tr><th>Security Plugin</th><th>Desired State</th></tr></thead>
                      <tbody>
                        ${secPlugins.length ? secPlugins.map(p => `
                          <tr>
                            <td>${escapeHtml(p.name)}</td>
                            <td><span class="status-pill ${p.desired_state === "ENABLED" ? "status-enabled" : "status-disabled"}">${escapeHtml(p.desired_state)}</span></td>
                          </tr>
                        `).join("") : `<tr><td colspan="2">No security agent plugin status reported.</td></tr>`}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
              <div class="line-section inst-card-net">
                <div class="line-section-head">
                  <span style="color:var(--vcn-accent);">VNIC Security Controls &amp; Attached NSGs</span>
                  <span class="color-pill pill-vcn">${instNsgRows.length} NSG Attachment(s)</span>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>VNIC</th><th>Private IP</th><th>Public IP</th><th>Source/Dest Check</th><th>Security Lists</th><th>NSGs</th></tr></thead>
                    <tbody>
                      ${vnics.length ? vnics.map(v => `
                        <tr>
                          <td>${escapeHtml(v.display_name)}</td>
                          <td><span class="color-pill pill-neutral">${escapeHtml(v.private_ip || "-")}</span></td>
                          <td>${v.public_ip ? `<span class="color-pill pill-gw">${escapeHtml(v.public_ip)}</span>` : "-"}</td>
                          <td><span class="status-pill ${v.skip_source_dest_check ? "status-disabled" : "status-enabled"}">${v.skip_source_dest_check ? "Skipped (Forwarding)" : "Enforced"}</span></td>
                          <td>${(v.security_list_names || []).length ? v.security_list_names.map(s => `<span class="color-pill pill-sec">${escapeHtml(s)}</span>`).join(" ") : "-"}</td>
                          <td>${(v.nsg_names || []).length ? v.nsg_names.map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") : "-"}</td>
                        </tr>
                      `).join("") : `<tr><td colspan="6">No VNICs attached.</td></tr>`}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>`;
        } else if (curITab === "management") {
          const instMaint = (computeData.maintenance_events || []).filter(ev => ev.instance_name === inst.display_name);
          instPanelHtml = `
            <div class="line-stack">
              <div class="line-section inst-card-agent">
                <div class="line-section-head">
                  <span style="color:var(--nsg-accent);">Oracle Cloud Agent &amp; Plugins</span>
                  <span class="color-pill pill-nsg">Monitoring: ${inst.monitoring_disabled ? "Disabled" : "Enabled"} · Management: ${inst.management_disabled ? "Disabled" : "Enabled"} · All Plugins: ${inst.all_plugins_disabled ? "Disabled" : "Enabled"}</span>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Plugin Name</th><th>Desired State</th></tr></thead>
                    <tbody>
                      ${plugins.length ? plugins.map(p => `
                        <tr>
                          <td>${escapeHtml(p.name)}</td>
                          <td><span class="status-pill ${p.desired_state === "ENABLED" ? "status-enabled" : "status-disabled"}">${escapeHtml(p.desired_state)}</span></td>
                        </tr>
                      `).join("") : `<tr><td colspan="2">No Oracle Cloud Agent plugin configuration returned by OCI.</td></tr>`}
                    </tbody>
                  </table>
                </div>
              </div>

              <div class="line-section inst-card-place">
                <div class="line-section-head">
                  <span style="color:var(--comp-accent);">Instance Console Connections</span>
                  <span class="color-pill pill-comp">${ccs.length} Connection(s)</span>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Connection Fingerprint</th><th>Host Key Fingerprint</th><th>State</th></tr></thead>
                    <tbody>
                      ${ccs.length ? ccs.map(c => `
                        <tr>
                          <td>${escapeHtml(c.fingerprint || "-")}</td>
                          <td>${escapeHtml(c.service_host_key_fingerprint || "-")}</td>
                          <td>${statePillHtml(c.lifecycle_state)}</td>
                        </tr>
                      `).join("") : `<tr><td colspan="3" style="color:var(--text-muted);">No console connections configured for this instance.</td></tr>`}
                    </tbody>
                  </table>
                </div>
              </div>

              <div class="line-section inst-card-compute">
                <div class="line-section-head">
                  <span style="color:var(--rt-accent);">Maintenance Schedule &amp; Events</span>
                  <span class="color-pill pill-rt">${instMaint.length} Event(s)</span>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Event</th><th>Category</th><th>Reason</th><th>Action</th><th>Window Start</th><th>State</th></tr></thead>
                    <tbody>
                      ${instMaint.length ? instMaint.map(ev => `
                        <tr>
                          <td>${escapeHtml(ev.display_name)}</td>
                          <td>${escapeHtml(ev.maintenance_category)}</td>
                          <td>${escapeHtml(ev.maintenance_reason)}</td>
                          <td>${escapeHtml(ev.instance_action)}</td>
                          <td>${escapeHtml(formatUtc(ev.time_window_start))}</td>
                          <td>${statePillHtml(ev.lifecycle_state)}</td>
                        </tr>
                      `).join("") : `<tr><td colspan="6" style="color:var(--text-muted);">No scheduled maintenance events (${inst.time_maintenance_reboot_due ? `Reboot due: ${escapeHtml(formatUtc(inst.time_maintenance_reboot_due))}` : "None due"}).</td></tr>`}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>`;
        } else if (curITab === "os_management") {
          const osmhPlugin = plugins.find(p => p.name === "OS Management Hub Agent");
          instPanelHtml = `
            <div class="line-section inst-card-image">
              <div class="line-section-head">
                <span style="color:var(--subnet-accent);">OCI OS Management Hub</span>
                <span class="status-pill ${osmh.registered ? "status-enabled" : "status-disabled"}">${escapeHtml(osmh.status || "Not Registered")}</span>
              </div>
              ${osmh.registered ? `
                <div class="line-kv-list">
                  ${kvRow("OS Family / Name", `${escapeHtml(osmh.os_family || "-")} / ${escapeHtml(osmh.os_name || "-")}`)}
                  ${kvRow("Kernel Version", escapeHtml(osmh.os_kernel_version || "-"))}
                  ${kvRow("Architecture", escapeHtml(osmh.architecture || "-"))}
                  ${kvRow("Agent Version", escapeHtml(osmh.agent_version || "-"))}
                  ${kvRow("Installed Packages", `${osmh.installed_packages ?? "-"}`)}
                  ${kvRow("Total Updates Available", `${osmh.updates_available ?? 0}`)}
                  ${kvRow("Security / Bug / Other Updates", `${osmh.security_updates_available ?? 0} Security · ${osmh.bug_updates_available ?? 0} Bug · ${osmh.other_updates_available ?? 0} Other`)}
                  ${kvRow("Reboot Required", osmh.is_reboot_required ? "Yes" : "No")}
                  ${kvRow("Last Check-In", escapeHtml(formatUtc(osmh.time_last_checkin)))}
                </div>
              ` : `
                <div class="line-kv-list">
                  ${kvRow("OS Management Hub Registration", "Not registered as a Managed Instance in OCI OS Management Hub")}
                  ${kvRow("OS Management Hub Agent Plugin", `<span class="status-pill ${osmhPlugin?.desired_state === "ENABLED" ? "status-enabled" : "status-disabled"}">${escapeHtml(osmhPlugin?.desired_state || "DISABLED")}</span>`)}
                  ${kvRow("Instance Operating System", escapeHtml(inst.operating_system || "-"))}
                  ${kvRow("Source Image", escapeHtml(inst.image_name || "-"))}
                </div>
              `}
            </div>`;
        } else if (curITab === "monitoring") {
          const monPlugin = plugins.find(p => p.name === "Compute Instance Monitoring");
          const headerChip = `
            <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding:8px 12px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-subtle);margin-bottom:8px;">
              <span style="font-size:15.5px;color:var(--vcn-accent);">OCI Monitoring Telemetry (oci_computeagent)</span>
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                <span class="status-pill ${monPlugin?.desired_state === "ENABLED" ? "status-enabled" : "status-disabled"}">Agent Plugin: ${escapeHtml(monPlugin?.desired_state || "-")}</span>
                <span class="color-pill pill-vcn">Last Poll: ${inst.metrics_updated_at ? escapeHtml(formatUtc(inst.metrics_updated_at)) : "Pending"}</span>
              </div>
            </div>
          `;
          instPanelHtml = `${headerChip}${renderOciMetricsTabHtml("instances", inst.id, "oci_computeagent")}`;
        } else if (curITab === "work_requests") {
          instPanelHtml = `
            <div class="line-section inst-card-compute">
              <div class="line-section-head">
                <span style="color:var(--rt-accent);">Work Requests</span>
                <span class="color-pill pill-rt">${wrs.length} Work Request(s)</span>
              </div>
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Operation</th>
                      <th>Status</th>
                      <th>Progress</th>
                      <th>Accepted</th>
                      <th>Started</th>
                      <th>Finished</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${wrs.length ? wrs.map(w => `
                      <tr>
                        <td>${escapeHtml(w.operation_type || "-")}</td>
                        <td><span class="status-pill ${w.status === "SUCCEEDED" ? "status-enabled" : (w.status === "FAILED" ? "status-disabled" : "")}">${escapeHtml(w.status || "-")}</span></td>
                        <td>${w.percent_complete !== null && w.percent_complete !== undefined ? `${w.percent_complete}%` : "-"}</td>
                        <td>${escapeHtml(formatUtc(w.time_accepted))}</td>
                        <td>${escapeHtml(formatUtc(w.time_started))}</td>
                        <td>${escapeHtml(formatUtc(w.time_finished))}</td>
                      </tr>
                    `).join("") : `<tr><td colspan="6" style="color:var(--text-muted);">No recent OCI Work Requests found for this instance.</td></tr>`}
                  </tbody>
                </table>
              </div>
            </div>`;
        } else if (curITab === "tags") {
          const tagRows = [];
          Object.entries(defTags).forEach(([ns, kvs]) => {
            Object.entries(kvs || {}).forEach(([k, val]) => {
              tagRows.push(`<tr><td><span class="color-pill pill-vcn">Defined</span></td><td>${escapeHtml(ns)}</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(val))}</td></tr>`);
            });
          });
          Object.entries(freeTags).forEach(([k, val]) => {
            tagRows.push(`<tr><td><span class="color-pill pill-sec">Freeform</span></td><td>-</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(val))}</td></tr>`);
          });
          Object.entries(sysTags).forEach(([ns, kvs]) => {
            Object.entries(kvs || {}).forEach(([k, val]) => {
              tagRows.push(`<tr><td><span class="color-pill pill-neutral">System</span></td><td>${escapeHtml(ns)}</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(val))}</td></tr>`);
            });
          });
          instPanelHtml = `
            <div class="line-section inst-card-place">
              <div class="line-section-head">
                <span style="color:var(--comp-accent);">Tags (Defined, Freeform &amp; System)</span>
                <span class="color-pill pill-comp">${totalTagsCount} Tag(s)</span>
              </div>
              <div class="table-wrap">
                <table>
                  <thead><tr><th>Tag Type</th><th>Namespace</th><th>Key</th><th>Value</th></tr></thead>
                  <tbody>${tagRows.length ? tagRows.join("") : `<tr><td colspan="4" style="color:var(--text-muted);">No tags assigned to this instance.</td></tr>`}</tbody>
                </table>
              </div>
            </div>`;
        }

        return `
          <div class="vcn-group-card inst-flat-card ${iOpen ? "expanded" : ""}" data-inst-item="${escapeAttr(itemKey)}">
            <button type="button" class="vcn-group-header" onclick="toggleInstItem('${escapeAttr(itemKey)}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                ${ociMonDotHtml(inst.id, inst.display_name, "Instance")}
                <span class="icon-badge icon-vcn">
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="6" rx="1"/><rect x="3" y="14" width="18" height="6" rx="1"/></svg>
                </span>
                <span class="vcn-group-title">${escapeHtml(inst.display_name)}</span>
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
                <span class="color-pill pill-comp">Compartment: ${escapeHtml(inst.compartment_name)}</span>
                <span class="color-pill pill-vcn">VCN: ${escapeHtml(vcnLabel)}</span>
                <span class="color-pill pill-subnet">Subnet: ${escapeHtml(subnetLabel)}</span>
                ${privIp && privIp !== "-" ? `<span class="color-pill pill-neutral">Private: ${escapeHtml(privIp)}</span>` : ""}
                ${pubIp ? `<span class="color-pill pill-gw">Public: ${escapeHtml(pubIp)}</span>` : ""}
                <span class="color-pill pill-neutral">${escapeHtml(inst.operating_system || "-")}</span>
                ${statePillHtml(inst.lifecycle_state)}
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="inner-tabs">
                ${iTabBtn("details", "Details")}
                ${iTabBtn("networking", "Networking", vnics.length)}
                ${iTabBtn("storage", "Storage", vols.length)}
                ${iTabBtn("security", "Security")}
                ${iTabBtn("management", "Management")}
                ${iTabBtn("os_management", "OS Management")}
                ${iTabBtn("monitoring", "Monitoring")}
                ${iTabBtn("work_requests", "Work Requests", wrs.length)}
                ${iTabBtn("tags", "Tags", totalTagsCount)}
              </div>
              ${instPanelHtml}
            </div>
          </div>
        `;
      }).join("");

      return `<div class="vcn-group-list">${cards}</div>`;
    }

    function renderInstanceMaintenanceView() {
      const items = filterInstList(computeData.maintenance_events, m => `${m.instance_name} ${m.maintenance_category} ${m.maintenance_reason} ${m.instance_action}`);
      if (items.length === 0) {
        return `<div class="empty-state">No Instance Maintenance events found for the current filter.</div>`;
      }

      const groups = groupInstByCompartment(items);
      const cards = groups.map(g => {
        const gOpen = expandedInstGroups.has(g.key);
        const rows = g.items.map(ev => `
          <tr>
            <td>${escapeHtml(ev.instance_name)}</td>
            <td>${escapeHtml(ev.display_name)}</td>
            <td><span class="color-pill pill-sec">${escapeHtml(ev.maintenance_category)}</span></td>
            <td>${escapeHtml(ev.maintenance_reason)}</td>
            <td><span class="color-pill pill-rt">${escapeHtml(ev.instance_action)}</span></td>
            <td>${escapeHtml(formatUtc(ev.time_window_start))} (${escapeHtml(ev.estimated_duration)})</td>
            <td>${ev.can_reschedule ? "Yes" : "No"}</td>
            <td>${statePillHtml(ev.lifecycle_state)}</td>
          </tr>
        `).join("");

        return `
          <div class="vcn-group-card inst-group-card ${gOpen ? "expanded" : ""}" data-inst-group="${escapeAttr(g.key)}">
            <button type="button" class="vcn-group-header" onclick="toggleInstGroup('${escapeAttr(g.key)}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                <span class="icon-badge icon-sec">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/></svg>
                </span>
                <span class="vcn-group-title">Compartment: ${escapeHtml(g.compartment)}</span>
              </div>
              <div class="vcn-group-right">
                <span class="color-pill pill-sec">${g.items.length} Event(s)</span>
                <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Instance</th>
                      <th>Event</th>
                      <th>Category</th>
                      <th>Reason</th>
                      <th>Action</th>
                      <th>Window &amp; Duration</th>
                      <th>Reschedule</th>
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

    function renderDedicatedHostsView() {
      const items = filterInstList(computeData.dedicated_hosts, h => `${h.dedicated_vm_host_shape} ${h.availability_domain}`);
      if (items.length === 0) {
        return `<div class="empty-state">No Dedicated VM Hosts found for the current filter.</div>`;
      }

      const groups = groupInstByCompartment(items);
      const cards = groups.map(g => {
        const gOpen = expandedInstGroups.has(g.key);
        const hostCards = g.items.map(h => {
          const hKey = `dvh::${h.id}`;
          const hOpen = expandedInstItems.has(hKey);
          const hosted = h.hosted_instances || [];
          const hostedRows = hosted.length === 0
            ? `<tr><td colspan="5">No instances running on this Dedicated Host.</td></tr>`
            : hosted.map(hi => `
                <tr>
                  <td>${escapeHtml(hi.instance_name)}</td>
                  <td><span class="color-pill pill-rt">${escapeHtml(hi.shape)}</span></td>
                  <td>${escapeHtml(hi.availability_domain)}</td>
                  <td>${hi.is_memory_encryption_enabled ? "Enabled" : "Disabled"}</td>
                  <td>${escapeHtml(formatUtc(hi.time_created))}</td>
                </tr>
              `).join("");

          return `
            <div class="sub-group-card ${hOpen ? "expanded" : ""}">
              <button type="button" class="sub-group-header" onclick="toggleInstItem('${escapeAttr(hKey)}')">
                <div class="vcn-group-left">
                  ${chevronSvg()}
                  <span class="icon-badge icon-rt">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>
                  </span>
                  <span>${escapeHtml(h.display_name)}</span>
                  <span class="color-pill pill-rt">${escapeHtml(h.dedicated_vm_host_shape)}</span>
                </div>
                <div class="vcn-group-right">
                  <span class="color-pill pill-vcn">OCPUs: ${h.remaining_ocpus ?? "-"} / ${h.total_ocpus ?? "-"} free</span>
                  <span class="color-pill pill-subnet">RAM: ${h.remaining_memory_in_gbs ?? "-"} / ${h.total_memory_in_gbs ?? "-"} GB free</span>
                  <span class="color-pill pill-neutral">${hosted.length} Hosted</span>
                  ${statePillHtml(h.lifecycle_state)}
                </div>
              </button>
              <div class="sub-group-body">
                <div style="margin-bottom:8px;display:flex;gap:8px;flex-wrap:wrap;">
                  <span class="color-pill pill-neutral">AD: ${escapeHtml(h.availability_domain)}</span>
                  <span class="color-pill pill-neutral">Fault Domain: ${escapeHtml(h.fault_domain)}</span>
                  <span class="color-pill pill-neutral">Memory Encryption: ${h.is_memory_encryption_enabled ? "Yes" : "No"}</span>
                  <span class="color-pill pill-neutral">Burstable: ${h.is_burstable ? "Yes" : "No"}</span>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Hosted Instance</th>
                        <th>Shape</th>
                        <th>Availability Domain</th>
                        <th>Memory Encryption</th>
                        <th>Created</th>
                      </tr>
                    </thead>
                    <tbody>${hostedRows}</tbody>
                  </table>
                </div>
              </div>
            </div>
          `;
        }).join("");

        return `
          <div class="vcn-group-card inst-group-card ${gOpen ? "expanded" : ""}" data-inst-group="${escapeAttr(g.key)}">
            <button type="button" class="vcn-group-header" onclick="toggleInstGroup('${escapeAttr(g.key)}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                <span class="icon-badge icon-rt">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2"/></svg>
                </span>
                <span class="vcn-group-title">Compartment: ${escapeHtml(g.compartment)}</span>
              </div>
              <div class="vcn-group-right">
                <span class="color-pill pill-rt">${g.items.length} Dedicated Host(s)</span>
                <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="sub-group-list">${hostCards}</div>
            </div>
          </div>
        `;
      }).join("");

      return `<div class="vcn-group-list">${cards}</div>`;
    }

    function renderInstanceConfigsView() {
      const items = filterInstList(computeData.instance_configs, ic => `${ic.shape} ${ic.image_name} ${ic.subnet_name}`);
      if (items.length === 0) {
        return `<div class="empty-state">No Instance Configurations found for the current filter.</div>`;
      }

      const groups = groupInstByCompartment(items);
      const cards = groups.map(g => {
        const gOpen = expandedInstGroups.has(g.key);
        const rows = g.items.map(ic => `
          <tr>
            <td>${escapeHtml(ic.display_name)}</td>
            <td><span class="color-pill pill-rt">${escapeHtml(ic.shape)}</span> ${ic.ocpus !== null ? `(${ic.ocpus} OCPU / ${ic.memory_in_gbs} GB)` : ""}</td>
            <td>${escapeHtml(ic.image_name)}</td>
            <td><span class="color-pill pill-subnet">${escapeHtml(ic.subnet_name)}</span></td>
            <td>${ic.assign_public_ip ? "Public IP" : "Private Only"}</td>
            <td>${(ic.nsg_names || []).length ? ic.nsg_names.map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") : "-"}</td>
            <td>${ic.block_volumes_count || 0}</td>
            <td>${escapeHtml(ic.region)}</td>
          </tr>
        `).join("");

        return `
          <div class="vcn-group-card inst-group-card ${gOpen ? "expanded" : ""}" data-inst-group="${escapeAttr(g.key)}">
            <button type="button" class="vcn-group-header" onclick="toggleInstGroup('${escapeAttr(g.key)}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                <span class="icon-badge icon-vcn">${vcnIconSvg()}</span>
                <span class="vcn-group-title">Compartment: ${escapeHtml(g.compartment)}</span>
              </div>
              <div class="vcn-group-right">
                <span class="color-pill pill-vcn">${g.items.length} Configuration(s)</span>
                <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Configuration Name</th>
                      <th>Shape &amp; Specs</th>
                      <th>Source Image</th>
                      <th>Target Subnet</th>
                      <th>IP Assignment</th>
                      <th>NSGs</th>
                      <th>Block Vols</th>
                      <th>Region</th>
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

    function renderInstancePoolsView() {
      const items = filterInstList(computeData.instance_pools, p => `${p.instance_configuration_name} ${p.pool_type}`);
      if (items.length === 0) {
        return `<div class="empty-state">No Instance Pools found for the current filter.</div>`;
      }

      const groups = groupInstByCompartment(items);
      const cards = groups.map(g => {
        const gOpen = expandedInstGroups.has(g.key);
        const poolCards = g.items.map(p => {
          const pKey = `pool::${p.id}`;
          const pOpen = expandedInstItems.has(pKey);
          const members = p.pool_members || [];
          const placements = p.placements || [];
          const lbs = p.load_balancers || [];

          const memberRows = members.length === 0
            ? `<tr><td colspan="5">No instances currently in this pool.</td></tr>`
            : members.map(m => `
                <tr>
                  <td>${escapeHtml(m.display_name)}</td>
                  <td><span class="color-pill pill-rt">${escapeHtml(m.shape)}</span></td>
                  <td>${escapeHtml(m.availability_domain)}</td>
                  <td>${escapeHtml(m.fault_domain)}</td>
                  <td>${statePillHtml(m.state)}</td>
                </tr>
              `).join("");

          return `
            <div class="sub-group-card ${pOpen ? "expanded" : ""}">
              <button type="button" class="sub-group-header" onclick="toggleInstItem('${escapeAttr(pKey)}')">
                <div class="vcn-group-left">
                  ${chevronSvg()}
                  <span class="icon-badge icon-subnet">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="5" r="3"/><circle cx="5" cy="19" r="3"/><circle cx="19" cy="19" r="3"/></svg>
                  </span>
                  <span>${escapeHtml(p.display_name)}</span>
                  <span class="color-pill pill-rt">Config: ${escapeHtml(p.instance_configuration_name)}</span>
                </div>
                <div class="vcn-group-right">
                  <span class="color-pill pill-subnet">Size: ${p.current_size} / ${p.size}</span>
                  <span class="color-pill pill-gw">${lbs.length} LB Attachment(s)</span>
                  ${statePillHtml(p.lifecycle_state)}
                </div>
              </button>
              <div class="sub-group-body">
                <div class="vcn-visual-grid" style="margin-bottom:8px;">
                  <div class="visual-box">
                    <div class="visual-box-head"><span style="color:var(--subnet-accent);">Placement Configurations</span></div>
                    ${placements.length ? placements.map(pl => `
                      <div class="visual-item">
                        <span>${escapeHtml(pl.availability_domain)}</span>
                        <span class="color-pill pill-subnet">${escapeHtml(pl.primary_subnet_name)}</span>
                      </div>
                    `).join("") : `<span class="field-hint">No placement details</span>`}
                  </div>
                  <div class="visual-box">
                    <div class="visual-box-head"><span style="color:var(--gw-accent);">Attached Load Balancers</span></div>
                    ${lbs.length ? lbs.map(lb => `
                      <div class="visual-item">
                        <span>${escapeHtml(lb.backend_set_name)} (Port ${lb.port ?? "-"})</span>
                        ${statePillHtml(lb.lifecycle_state)}
                      </div>
                    `).join("") : `<span class="field-hint">No load balancers attached</span>`}
                  </div>
                </div>
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Pool Instance</th>
                        <th>Shape</th>
                        <th>Availability Domain</th>
                        <th>Fault Domain</th>
                        <th>State</th>
                      </tr>
                    </thead>
                    <tbody>${memberRows}</tbody>
                  </table>
                </div>
              </div>
            </div>
          `;
        }).join("");

        return `
          <div class="vcn-group-card inst-group-card ${gOpen ? "expanded" : ""}" data-inst-group="${escapeAttr(g.key)}">
            <button type="button" class="vcn-group-header" onclick="toggleInstGroup('${escapeAttr(g.key)}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                <span class="icon-badge icon-subnet">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="6" rx="1"/><rect x="3" y="14" width="18" height="6" rx="1"/></svg>
                </span>
                <span class="vcn-group-title">Compartment: ${escapeHtml(g.compartment)}</span>
              </div>
              <div class="vcn-group-right">
                <span class="color-pill pill-subnet">${g.items.length} Instance Pool(s)</span>
                <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="sub-group-list">${poolCards}</div>
            </div>
          </div>
        `;
      }).join("");

      return `<div class="vcn-group-list">${cards}</div>`;
    }

    function renderAutoscalingView() {
      const items = filterInstList(computeData.autoscaling_configs, a => `${a.resource_name} ${a.resource_type}`);
      if (items.length === 0) {
        return `<div class="empty-state">No Autoscaling Configurations found for the current filter.</div>`;
      }

      const groups = groupInstByCompartment(items);
      const cards = groups.map(g => {
        const gOpen = expandedInstGroups.has(g.key);
        const acCards = g.items.map(ac => {
          const acKey = `ac::${ac.id}`;
          const acOpen = expandedInstItems.has(acKey);
          const policies = ac.policies || [];

          const polRows = policies.length === 0
            ? `<tr><td colspan="6">No scaling policies defined.</td></tr>`
            : policies.map(p => `
                <tr>
                  <td>${escapeHtml(p.display_name)}</td>
                  <td><span class="color-pill pill-rt">${escapeHtml(p.policy_type)}</span></td>
                  <td>${p.initial ?? "-"} / ${p.min ?? "-"} / ${p.max ?? "-"}</td>
                  <td>${p.rules_count}</td>
                  <td><span class="status-pill ${p.is_enabled ? "status-enabled" : "status-disabled"}">${p.is_enabled ? "Enabled" : "Disabled"}</span></td>
                </tr>
              `).join("");

          return `
            <div class="sub-group-card ${acOpen ? "expanded" : ""}">
              <button type="button" class="sub-group-header" onclick="toggleInstItem('${escapeAttr(acKey)}')">
                <div class="vcn-group-left">
                  ${chevronSvg()}
                  <span class="icon-badge icon-gw">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 6 13.5 15.5 8.5 10.5 1 18"/><polyline points="17 6 23 6 23 12"/></svg>
                  </span>
                  <span>${escapeHtml(ac.display_name)}</span>
                  <span class="color-pill pill-subnet">Target: ${escapeHtml(ac.resource_name)}</span>
                </div>
                <div class="vcn-group-right">
                  <span class="color-pill pill-neutral">Cooldown: ${ac.cool_down_in_seconds ?? "-"}s</span>
                  <span class="color-pill pill-rt">${policies.length} Policy(ies)</span>
                  <span class="status-pill ${ac.is_enabled ? "status-enabled" : "status-disabled"}">${ac.is_enabled ? "Enabled" : "Disabled"}</span>
                </div>
              </button>
              <div class="sub-group-body">
                <div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Policy Name</th>
                        <th>Policy Type</th>
                        <th>Initial / Min / Max</th>
                        <th>Rules Count</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>${polRows}</tbody>
                  </table>
                </div>
              </div>
            </div>
          `;
        }).join("");

        return `
          <div class="vcn-group-card inst-group-card ${gOpen ? "expanded" : ""}" data-inst-group="${escapeAttr(g.key)}">
            <button type="button" class="vcn-group-header" onclick="toggleInstGroup('${escapeAttr(g.key)}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                <span class="icon-badge icon-gw">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 6 13.5 15.5 8.5 10.5 1 18"/></svg>
                </span>
                <span class="vcn-group-title">Compartment: ${escapeHtml(g.compartment)}</span>
              </div>
              <div class="vcn-group-right">
                <span class="color-pill pill-gw">${g.items.length} Autoscaling Config(s)</span>
                <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="sub-group-list">${acCards}</div>
            </div>
          </div>
        `;
      }).join("");

      return `<div class="vcn-group-list">${cards}</div>`;
    }

    function renderCapacityReservationsView() {
      const items = filterInstList(computeData.capacity_reservations, cr => `${cr.availability_domain}`);
      if (items.length === 0) {
        return `<div class="empty-state">No Capacity Reservations found for the current filter.</div>`;
      }

      const groups = groupInstByCompartment(items);
      const cards = groups.map(g => {
        const gOpen = expandedInstGroups.has(g.key);
        const crCards = g.items.map(cr => {
          const crKey = `cr::${cr.id}`;
          const crOpen = expandedInstItems.has(crKey);
          const cfgs = cr.configs || [];
          const resInsts = cr.reserved_instances || [];

          const cfgRows = cfgs.length === 0
            ? `<tr><td colspan="5">No shape reservation configurations.</td></tr>`
            : cfgs.map(c => `
                <tr>
                  <td><span class="color-pill pill-rt">${escapeHtml(c.instance_shape)}</span></td>
                  <td>${c.ocpus !== null ? `${c.ocpus} OCPU / ${c.memory_in_gbs} GB` : "-"}</td>
                  <td>${escapeHtml(c.fault_domain)}</td>
                  <td>${c.used_count} / ${c.reserved_count}</td>
                  <td>${c.reserved_count - c.used_count} available</td>
                </tr>
              `).join("");

          return `
            <div class="sub-group-card ${crOpen ? "expanded" : ""}">
              <button type="button" class="sub-group-header" onclick="toggleInstItem('${escapeAttr(crKey)}')">
                <div class="vcn-group-left">
                  ${chevronSvg()}
                  <span class="icon-badge icon-nsg">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/></svg>
                  </span>
                  <span>${escapeHtml(cr.display_name)}</span>
                  <span class="color-pill pill-neutral">${escapeHtml(cr.availability_domain)}</span>
                </div>
                <div class="vcn-group-right">
                  <span class="color-pill pill-nsg">Used: ${cr.used_instance_count} / ${cr.reserved_instance_count}</span>
                  ${cr.is_default_reservation ? `<span class="color-pill pill-vcn">Default</span>` : ""}
                  ${statePillHtml(cr.lifecycle_state)}
                </div>
              </button>
              <div class="sub-group-body">
                <div class="table-wrap" style="margin-bottom:8px;">
                  <table>
                    <thead>
                      <tr>
                        <th>Reserved Shape</th>
                        <th>Shape Config</th>
                        <th>Fault Domain</th>
                        <th>Used / Reserved</th>
                        <th>Available</th>
                      </tr>
                    </thead>
                    <tbody>${cfgRows}</tbody>
                  </table>
                </div>
                ${resInsts.length ? `
                  <div style="display:flex;gap:6px;flex-wrap:wrap;">
                    <span>Running Instances:</span>
                    ${resInsts.map(ri => `<span class="color-pill pill-vcn">${escapeHtml(ri.instance_name)} (${escapeHtml(ri.shape)})</span>`).join("")}
                  </div>
                ` : `<span class="field-hint">No instances currently consuming this reservation.</span>`}
              </div>
            </div>
          `;
        }).join("");

        return `
          <div class="vcn-group-card inst-group-card ${gOpen ? "expanded" : ""}" data-inst-group="${escapeAttr(g.key)}">
            <button type="button" class="vcn-group-header" onclick="toggleInstGroup('${escapeAttr(g.key)}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                <span class="icon-badge icon-nsg">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2L2 7l10 5 10-5-10-5z"/></svg>
                </span>
                <span class="vcn-group-title">Compartment: ${escapeHtml(g.compartment)}</span>
              </div>
              <div class="vcn-group-right">
                <span class="color-pill pill-nsg">${g.items.length} Reservation(s)</span>
                <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="sub-group-list">${crCards}</div>
            </div>
          </div>
        `;
      }).join("");

      return `<div class="vcn-group-list">${cards}</div>`;
    }

    function renderCustomImagesView() {

      return `<div class="vcn-group-list">${cards}</div>`;
    }

    function renderCustomImagesView() {
      const items = filterInstList(computeData.custom_images, im => `${im.operating_system} ${im.operating_system_version} ${im.launch_mode}`);
      if (items.length === 0) {
        return `<div class="empty-state">No Custom Images found for the current filter.</div>`;
      }

      const groups = groupInstByCompartment(items);
      const cards = groups.map(g => {
        const gOpen = expandedInstGroups.has(g.key);
        const rows = g.items.map(im => `
          <tr>
            <td>${escapeHtml(im.display_name)}</td>
            <td><span class="color-pill pill-vcn">${escapeHtml(im.operating_system)} ${escapeHtml(im.operating_system_version)}</span></td>
            <td>${im.billable_size_in_gbs ?? "-"} GB (${im.size_in_mbs ?? "-"} MB)</td>
            <td>${escapeHtml(im.launch_mode)}</td>
            <td>${escapeHtml(im.network_type || "-")} / ${escapeHtml(im.boot_volume_type || "-")}</td>
            <td>${escapeHtml(formatUtc(im.time_created))}</td>
            <td>${statePillHtml(im.lifecycle_state)}</td>
          </tr>
        `).join("");

        return `
          <div class="vcn-group-card inst-group-card ${gOpen ? "expanded" : ""}" data-inst-group="${escapeAttr(g.key)}">
            <button type="button" class="vcn-group-header" onclick="toggleInstGroup('${escapeAttr(g.key)}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                <span class="icon-badge icon-vcn">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>
                </span>
                <span class="vcn-group-title">Compartment: ${escapeHtml(g.compartment)}</span>
              </div>
              <div class="vcn-group-right">
                <span class="color-pill pill-vcn">${g.items.length} Custom Image(s)</span>
                <span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>
              </div>
            </button>
            <div class="vcn-group-body">
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Custom Image Name</th>
                      <th>Operating System</th>
                      <th>Size</th>
                      <th>Launch Mode</th>
                      <th>Network / Boot Type</th>
                      <th>Created</th>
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

    function renderReservedPublicIpsView() {
      const items = filterInstList(computeData.reserved_public_ips, p => `${p.ip_address} ${p.display_name} ${p.assigned_entity_type} ${p.assigned_private_ip} ${p.assigned_private_ip_name} ${p.compartment_name}`);
      if (items.length === 0) {
        return `<div class="empty-state">No Reserved Public IPv4 Addresses found for the current filter. Sync your tenancy from Settings → Accounts.</div>`;
      }

      const rows = items.map(p => `
        <tr>
          <td><span class="color-pill pill-subnet">${escapeHtml(p.ip_address)}</span></td>
          <td>${formatOcidCopy(p.id)}</td>
          <td><span class="color-pill pill-vcn">${escapeHtml(p.lifetime || "RESERVED")}</span> <span class="color-pill pill-neutral">${escapeHtml(p.scope || "REGION")}</span></td>
          <td><span class="color-pill pill-rt">${escapeHtml(p.assigned_entity_type || "Unassigned")}</span></td>
          <td>${p.assigned_private_ip && p.assigned_private_ip !== "-" ? `<span class="color-pill pill-neutral">${escapeHtml(p.assigned_private_ip)}</span>` : "-"}</td>
          <td><span class="color-pill pill-comp">${escapeHtml(p.compartment_name || "-")}</span></td>
          <td>${escapeHtml(p.region || "-")}</td>
          <td style="white-space:nowrap;">${escapeHtml(formatUtc(p.time_created))}</td>
          <td>${statePillHtml(p.lifecycle_state)}</td>
        </tr>
      `).join("");

      return `
        <div class="line-section inst-card-net">
          <div class="line-section-head">
            <span style="color:var(--vcn-accent);">Reserved Public IPv4 Addresses</span>
            <span class="color-pill pill-subnet">${items.length} Reserved IP(s)</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Public IPv4</th>
                  <th>OCID</th>
                  <th>Lifetime / Scope</th>
                  <th>Assigned Entity</th>
                  <th>Assigned Private IP</th>
                  <th>Compartment</th>
                  <th>Region</th>
                  <th>Created</th>
                  <th>State</th>
                </tr>
              </thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </div>`;
    }

    // ==================== STORAGE MODULE ====================
    const BLOCK_COMPONENTS = [
      { key: "block_volumes", label: "Block Volumes", color: "pill-vcn", icon: "icon-vcn" },
      { key: "block_volume_backups", label: "Block Volume Backups", color: "pill-rt", icon: "icon-rt" },
      { key: "block_volume_replicas", label: "Block Volume Replicas", color: "pill-gw", icon: "icon-gw" },
      { key: "boot_volumes", label: "Boot Volumes", color: "pill-subnet", icon: "icon-subnet" },
      { key: "boot_volume_backups", label: "Boot Volume Backups", color: "pill-sec", icon: "icon-sec" },
      { key: "boot_volume_replicas", label: "Boot Volume Replicas", color: "pill-nsg", icon: "icon-nsg" },
      { key: "volume_groups", label: "Volume Groups", color: "pill-comp", icon: "icon-vcn" },
      { key: "volume_group_backups", label: "Volume Group Backups", color: "pill-rt", icon: "icon-rt" },
      { key: "volume_group_replicas", label: "Volume Group Replicas", color: "pill-gw", icon: "icon-gw" },
      { key: "backup_policies", label: "Backup Policies", color: "pill-sec", icon: "icon-sec" }
    ];

    const FILE_COMPONENTS = [
      { key: "file_systems", label: "File Systems", color: "pill-subnet", icon: "icon-subnet" },
      { key: "mount_targets", label: "Mount Targets", color: "pill-vcn", icon: "icon-vcn" },
      { key: "outbound_connectors", label: "Outbound Connectors", color: "pill-rt", icon: "icon-rt" },
      { key: "snapshot_policies", label: "Snapshot Policies", color: "pill-sec", icon: "icon-sec" }
    ];

    const OBJECT_COMPONENTS = [
      { key: "buckets", label: "Buckets", color: "pill-gw", icon: "icon-gw" },
      { key: "private_endpoints", label: "Private Endpoints", color: "pill-nsg", icon: "icon-nsg" }
    ];

    function toggleStorageSection(key) {
      const isOpen = expandedStorageSections.has(key);
      if (isOpen) expandedStorageSections.delete(key);
      else expandedStorageSections.add(key);
      const card = Array.from(document.querySelectorAll(".st-section-card")).find(el => el.getAttribute("data-st-section") === key);
      if (card) {
        card.classList.toggle("expanded", !isOpen);
        return;
      }
      renderStorageBodyOnly(false);
    }

    function toggleStorageItem(key) {
      const isOpen = expandedStorageItems.has(key);
      if (isOpen) expandedStorageItems.delete(key);
      else expandedStorageItems.add(key);
      const card = Array.from(document.querySelectorAll(".st-item-card")).find(el => el.getAttribute("data-st-item") === key);
      if (card) {
        card.classList.toggle("expanded", !isOpen);
        if (!isOpen) {
          card.classList.add("just-expanded");
          setTimeout(() => card.classList.remove("just-expanded"), 220);
        }
        return;
      }
      renderStorageBodyOnly(false);
    }

    function expandAllStorage() {
      document.querySelectorAll(".st-section-card").forEach(el => {
        const k = el.getAttribute("data-st-section");
        if (k) expandedStorageSections.add(k);
      });
      document.querySelectorAll(".st-item-card").forEach(el => {
        const k = el.getAttribute("data-st-item");
        if (k) expandedStorageItems.add(k);
      });
      renderStorageBodyOnly(false);
    }

    function collapseAllStorage() {
      expandedStorageSections.clear();
      expandedStorageItems.clear();
      renderStorageBodyOnly(false);
    }

    function setBucketInnerTab(bucketId, tabKey) {
      bucketInnerTab[bucketId] = tabKey;
      const b = (storageData.buckets || []).find(x => x.id === bucketId);
      const bodyEl = Array.from(document.querySelectorAll("[data-bucket-body]")).find(el => el.getAttribute("data-bucket-body") === bucketId);
      if (b && bodyEl) {
        bodyEl.innerHTML = renderBucketInnerContent(b);
        return;
      }
      renderStorageBodyOnly(false);
    }

    function renderBucketInnerContent(b) {
      const curTab = bucketInnerTab[b.id] || "details";
      const objs = b.objects || [];
      const lifecycleRules = b.lifecycle_rules || [];
      const replPolicies = b.replication_policies || [];
      const pars = b.preauthenticated_requests || [];
      const retentionRules = b.retention_rules || [];
      const bm = b.metrics || {};
      const freeTags = b.freeform_tags || {};
      const defTags = b.defined_tags || {};
      const freeKeys = Object.keys(freeTags);
      const defCount = Object.values(defTags).reduce((s, ns) => s + Object.keys(ns || {}).length, 0);
      const totalTags = freeKeys.length + defCount;
      const mgmtCount = lifecycleRules.length + replPolicies.length + pars.length;

      const tabBtn = (tId, label, badge = null) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="setBucketInnerTab('${escapeAttr(b.id)}', '${tId}')">${tabIconSvg(tId)}<span>${label}</span>${badge !== null ? ` <span class="tab-count">${badge}</span>` : ""}</button>`;
      const kvRow = (label, val) => `<div class="line-kv-row"><span class="line-kv-label">${label}</span><span class="line-kv-val">${val}</span></div>`;

      let panelHtml = "";
      if (curTab === "details") {
        const encLabel = b.kms_key_id ? `<span class="color-pill pill-sec">Customer-Managed (KMS)</span>` : `<span class="color-pill pill-subnet">Oracle-Managed Key</span>`;
        const metaEntries = Object.entries(b.metadata || {});
        const metaStr = metaEntries.length ? metaEntries.map(([k, v]) => `${escapeHtml(k)}: ${escapeHtml(String(v))}`).join(", ") : "None";
        const createdByTag = (defTags["Oracle-Tags"] || {})["CreatedBy"] || "";
        const createdByDisplay = createdByTag
          ? `${escapeHtml(createdByTag)}`
          : (b.created_by ? `<span style="font-family:monospace;font-size:12.7px;">${escapeHtml(b.created_by)}</span>` : "-");
        panelHtml = `
          <div class="line-kv-grid">
            <div class="kv-card">
              <div class="kv-card-title">General &amp; Tiering Configuration</div>
              ${kvRow("Bucket Name", escapeHtml(b.display_name || "-"))}
              ${kvRow("Bucket OCID", formatOcidCopy(b.ocid))}
              ${kvRow("Namespace", escapeHtml(b.namespace || "-"))}
              ${kvRow("Bucket Scope", escapeHtml(b.bucket_scope || "NAMESPACE"))}
              ${kvRow("Default Storage Tier", `<span class="color-pill ${b.storage_tier === "Archive" ? "pill-sec" : "pill-gw"}">${escapeHtml(b.storage_tier || "Standard")}</span>`)}
              ${kvRow("Auto-Tiering", escapeHtml(b.auto_tiering || "Disabled"))}
              ${kvRow("Object Versioning", escapeHtml(b.versioning || "Disabled"))}
              ${kvRow("Object Events", b.object_events_enabled ? `<span class="color-pill pill-subnet">Enabled</span>` : "Disabled")}
              ${kvRow("Replication", b.replication_enabled ? `<span class="color-pill pill-gw">Enabled</span>` : "Disabled")}
              ${kvRow("Read-Only Mode", b.is_read_only ? `<span class="color-pill pill-sec">Read-Only</span>` : "Read/Write")}
            </div>
            <div class="kv-card">
              <div class="kv-card-title">Capacity, Identity &amp; Encryption</div>
              ${kvRow("Approximate Object Count", b.approximate_count !== null && b.approximate_count !== undefined ? String(b.approximate_count) : "-")}
              ${kvRow("Approximate Size", formatBytesHuman(b.approximate_size))}
              ${kvRow("Visibility / Access", `<span class="color-pill ${(b.public_access_type || "NoPublicAccess") === "NoPublicAccess" ? "pill-subnet" : "pill-sec"}">${escapeHtml(b.public_access_type || "NoPublicAccess")}</span>`)}
              ${kvRow("Encryption", encLabel)}
              ${kvRow("Bucket Key Enabled", b.is_bucket_key_enabled ? `<span class="color-pill pill-subnet">Enabled</span>` : "Disabled")}
              ${kvRow("Compartment", `<span class="color-pill pill-comp">${escapeHtml(b.compartment_name || "-")}</span>`)}
              ${kvRow("Region", escapeHtml(b.region || "-"))}
              ${kvRow("Created By", createdByDisplay)}
              ${kvRow("Created Time", escapeHtml(formatUtc(b.time_created)))}
              ${kvRow("ETag", `<span style="font-family:monospace;font-size:12.7px;">${escapeHtml(b.etag || "-")}</span>`)}
              ${kvRow("Custom Metadata", metaStr)}
            </div>
          </div>
        `;
      } else if (curTab === "objects") {
        if (objs.length === 0) {
          panelHtml = `<div class="empty-state" style="padding:18px;">No objects found in this bucket.</div>`;
        } else {
          const rows = objs.map(o => `
            <tr>
              <td style="font-family:monospace;font-size:13.8px;">${escapeHtml(o.name)}</td>
              <td>${formatBytesHuman(o.size)}</td>
              <td><span class="color-pill ${o.tier === "Archive" ? "pill-sec" : "pill-gw"}">${escapeHtml(o.tier || "Standard")}</span></td>
              <td>${escapeHtml(o.archival_state || "-")}</td>
              <td>${escapeHtml(formatUtc(o.time_created))}</td>
              <td>${escapeHtml(formatUtc(o.time_modified || o.time_created))}</td>
              <td style="font-family:monospace;font-size:12.7px;">${escapeHtml(o.md5 || "-")}</td>
              <td style="font-family:monospace;font-size:12.7px;">${escapeHtml(o.etag || "-")}</td>
            </tr>
          `).join("");
          panelHtml = `<div class="table-wrap"><table><thead><tr><th>Object Name</th><th>Size</th><th>Storage Tier</th><th>Archival State</th><th>Created</th><th>Last Modified</th><th>MD5</th><th>ETag</th></tr></thead><tbody>${rows}</tbody></table></div>`;
        }
      } else if (curTab === "management") {
        const lcHtml = lifecycleRules.length === 0
          ? `<div class="empty-state" style="padding:12px;">No Object Lifecycle Policy rules configured.</div>`
          : `<div class="table-wrap"><table><thead><tr><th>Rule Name</th><th>Action</th><th>Target</th><th>Age</th><th>Inclusion Prefixes</th><th>Status</th></tr></thead><tbody>${lifecycleRules.map(r => `
              <tr>
                <td>${escapeHtml(r.name)}</td>
                <td><span class="color-pill pill-vcn">${escapeHtml(r.action)}</span></td>
                <td>${escapeHtml(r.target)}</td>
                <td>${r.time_amount ?? "-"} ${escapeHtml(r.time_unit || "")}</td>
                <td>${(r.inclusion_prefixes || []).map(escapeHtml).join(", ") || "All"}</td>
                <td>${r.is_enabled ? `<span class="color-pill pill-subnet">Enabled</span>` : `<span class="color-pill pill-neutral">Disabled</span>`}</td>
              </tr>`).join("")}</tbody></table></div>`;
        const rpHtml = replPolicies.length === 0
          ? `<div class="empty-state" style="padding:12px;">No Replication Policies configured.</div>`
          : `<div class="table-wrap"><table><thead><tr><th>Policy Name</th><th>Destination Region</th><th>Destination Bucket</th><th>Status</th><th>Last Sync</th></tr></thead><tbody>${replPolicies.map(rp => `
              <tr>
                <td>${escapeHtml(rp.name)}</td>
                <td>${escapeHtml(rp.destination_region)}</td>
                <td>${escapeHtml(rp.destination_bucket)}</td>
                <td><span class="color-pill pill-gw">${escapeHtml(rp.status)}</span></td>
                <td>${escapeHtml(formatUtc(rp.time_last_sync))}</td>
              </tr>`).join("")}</tbody></table></div>`;
        const parHtml = pars.length === 0
          ? `<div class="empty-state" style="padding:12px;">No active Pre-Authenticated Requests (PARs).</div>`
          : `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Access Type</th><th>Target</th><th>Listing</th><th>Created</th><th>Expires</th></tr></thead><tbody>${pars.map(p => `
              <tr>
                <td>${escapeHtml(p.name)}</td>
                <td><span class="color-pill pill-rt">${escapeHtml(p.access_type)}</span></td>
                <td>${escapeHtml(p.object_name)}</td>
                <td>${escapeHtml(p.bucket_listing_action)}</td>
                <td>${escapeHtml(formatUtc(p.time_created))}</td>
                <td>${escapeHtml(formatUtc(p.time_expires))}</td>
              </tr>`).join("")}</tbody></table></div>`;
        panelHtml = `
          <div style="display:flex;flex-direction:column;gap:12px;">
            <div class="kv-card"><div class="kv-card-title">Object Lifecycle Policies (${lifecycleRules.length})</div>${lcHtml}</div>
            <div class="kv-card"><div class="kv-card-title">Replication Policies (${replPolicies.length})</div>${rpHtml}</div>
            <div class="kv-card"><div class="kv-card-title">Pre-Authenticated Requests (${pars.length})</div>${parHtml}</div>
          </div>
        `;
      } else if (curTab === "monitoring") {
        const fmtNum = v => (v === null || v === undefined) ? "-" : String(v);
        panelHtml = `
          <div class="line-kv-grid">
            <div class="kv-card">
              <div class="kv-card-title">Capacity Metrics (oci_objectstorage, 1h)</div>
              ${kvRow("StoredBytes (Mean)", bm.stored_bytes !== null && bm.stored_bytes !== undefined ? formatBytesHuman(bm.stored_bytes) : (b.approximate_size !== null && b.approximate_size !== undefined ? `${formatBytesHuman(b.approximate_size)} (Approx)` : "-"))}
              ${kvRow("ObjectCount (Mean)", bm.object_count !== null && bm.object_count !== undefined ? String(bm.object_count) : (b.approximate_count !== null && b.approximate_count !== undefined ? `${b.approximate_count} (Approx)` : "-"))}
              ${kvRow("AllRequests (1h Sum)", fmtNum(bm.all_requests))}
              ${kvRow("ListRequests (1h Sum)", fmtNum(bm.list_requests))}
            </div>
            <div class="kv-card">
              <div class="kv-card-title">Request &amp; Error Telemetry (1h Sum)</div>
              ${kvRow("GetRequests", fmtNum(bm.get_requests))}
              ${kvRow("PutRequests", fmtNum(bm.put_requests))}
              ${kvRow("ClientErrors (4xx)", fmtNum(bm.client_errors))}
              ${kvRow("ServerErrors (5xx)", fmtNum(bm.server_errors))}
            </div>
          </div>
        `;
      } else if (curTab === "policies") {
        const retHtml = retentionRules.length === 0
          ? `<div class="empty-state" style="padding:12px;">No Retention Rules (WORM locks) configured on this bucket.</div>`
          : `<div class="table-wrap"><table><thead><tr><th>Rule Name</th><th>Retention Duration</th><th>Lock Status</th><th>Created</th><th>Modified</th></tr></thead><tbody>${retentionRules.map(rr => `
              <tr>
                <td>${escapeHtml(rr.display_name)}</td>
                <td>${rr.time_amount ? `${rr.time_amount} ${escapeHtml(rr.time_unit)}` : "Indefinite"}</td>
                <td>${rr.time_rule_locked ? `<span class="color-pill pill-sec">Locked (${escapeHtml(formatUtc(rr.time_rule_locked))})</span>` : `<span class="color-pill pill-subnet">Unlocked</span>`}</td>
                <td>${escapeHtml(formatUtc(rr.time_created))}</td>
                <td>${escapeHtml(formatUtc(rr.time_modified))}</td>
              </tr>`).join("")}</tbody></table></div>`;
        panelHtml = `
          <div style="display:flex;flex-direction:column;gap:12px;">
            <div class="line-kv-grid">
              <div class="kv-card">
                <div class="kv-card-title">Access &amp; Security Posture</div>
                ${kvRow("Public Access Type", `<span class="color-pill ${(b.public_access_type || "NoPublicAccess") === "NoPublicAccess" ? "pill-subnet" : "pill-sec"}">${escapeHtml(b.public_access_type || "NoPublicAccess")}</span>`)}
                ${kvRow("Encryption Key", b.kms_key_id ? escapeHtml(b.kms_key_id) : "Oracle-managed encryption key")}
                ${kvRow("IAM Policy Scope", `Compartment: ${escapeHtml(b.compartment_name || "-")}`)}
                ${kvRow("Versioning / Read-Only", `${escapeHtml(b.versioning || "Disabled")} / ${b.is_read_only ? "Read-Only" : "Read/Write"}`)}
              </div>
            </div>
            <div class="kv-card">
              <div class="kv-card-title">Retention Rules / WORM Locks (${retentionRules.length})</div>
              ${retHtml}
            </div>
          </div>
        `;
      } else if (curTab === "tags") {
        const freeRows = freeKeys.map(k => `<tr><td>${escapeHtml(k)}</td><td>${escapeHtml(String(freeTags[k]))}</td></tr>`).join("");
        const defRows = [];
        Object.keys(defTags).forEach(ns => {
          Object.keys(defTags[ns] || {}).forEach(k => {
            defRows.push(`<tr><td><span class="color-pill pill-comp">${escapeHtml(ns)}</span></td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(defTags[ns][k]))}</td></tr>`);
          });
        });
        panelHtml = totalTags === 0
          ? `<div class="empty-state" style="padding:18px;">No freeform or defined tags attached to this bucket.</div>`
          : `<div style="display:flex;flex-direction:column;gap:12px;">
              ${freeKeys.length ? `<div class="kv-card"><div class="kv-card-title">Freeform Tags (${freeKeys.length})</div><div class="table-wrap"><table><thead><tr><th>Key</th><th>Value</th></tr></thead><tbody>${freeRows}</tbody></table></div></div>` : ""}
              ${defRows.length ? `<div class="kv-card"><div class="kv-card-title">Defined Tags (${defRows.length})</div><div class="table-wrap"><table><thead><tr><th>Namespace</th><th>Key</th><th>Value</th></tr></thead><tbody>${defRows.join("")}</tbody></table></div></div>` : ""}
            </div>`;
      }

      return `
        <div class="inner-tabs" style="margin-bottom:12px;">
          ${tabBtn("details", "Details")}
          ${tabBtn("objects", "Objects", objs.length)}
          ${tabBtn("management", "Management", mgmtCount)}
          ${tabBtn("monitoring", "Monitoring")}
          ${tabBtn("policies", "Policies", retentionRules.length)}
          ${tabBtn("tags", "Tags", totalTags)}
        </div>
        <div class="tab-panel-smooth">${panelHtml}</div>
      `;
    }

