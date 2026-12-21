// Extracted OCI UI module: oci_storage.js
    function renderStorageModule(container, stageClass) {
      const syncInfo = storageData.sync_info || {};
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
            <div class="sync-controls" id="stSyncControlsBar"></div>
          </div>
          <div class="net-tabs" id="stTabsBar"></div>
          <div class="tab-toolbar" id="stFilterToolbar"></div>
          <div id="stTabBody" style="flex:1;display:flex;flex-direction:column;"></div>
        </div>
      `;

      renderStorageControlsAndBody(false);
    }

    function getActiveStorageComponents() {
      if (activeStorageTab === "block_storage") return BLOCK_COMPONENTS;
      if (activeStorageTab === "file_storage") return FILE_COMPONENTS;
      return OBJECT_COMPONENTS;
    }

    function filterStorageList(items, extraSearchFn) {
      const q = stSearchFilter.trim().toLowerCase();
      return (items || []).filter(item => {
        if (stTenancyFilter !== "ALL" && item.tenancy_id !== stTenancyFilter) return false;
        if (stRegionFilter !== "ALL" && item.region !== stRegionFilter) return false;
        if (stCompartmentFilter !== "ALL" && item.compartment_name !== stCompartmentFilter) return false;
        if (!q) return true;
        const txt = [
          item.display_name,
          item.compartment_name,
          item.region,
          item.lifecycle_state,
          extraSearchFn ? extraSearchFn(item) : ""
        ].join(" ").toLowerCase();
        return txt.includes(q);
      });
    }

    function renderStorageControlsAndBody(animateBody) {
      const summary = storageData.summary || {};

      const controlsEl = document.getElementById("stSyncControlsBar");
      if (controlsEl) {
        const tenancyOpts = [
          { value: "ALL", label: "All Tenancies", color: "#64748b" },
          ...ociTenancies.map(t => ({ value: t.id, label: t.tenancy_name || "Tenancy", color: "#c74634" }))
        ];
        const allRegs = Array.from(new Set([
          ...(storageData.block_volumes || []).map(x => x.region),
          ...(storageData.boot_volumes || []).map(x => x.region),
          ...(storageData.buckets || []).map(x => x.region),
          ...(storageData.file_systems || []).map(x => x.region)
        ].filter(Boolean))).sort();
        const regionOpts = [
          { value: "ALL", label: "All Regions", color: "#64748b" },
          ...allRegs.map(r => ({ value: r, label: r, color: "#0ea5e9" }))
        ];

        const stAllRegs = getOciTenancyRegions(stTenancyFilter, [...(storageData.block_volumes || []), ...(storageData.buckets || [])]);
        const stRegionOpts = [
          { value: "ALL", label: "All Regions", color: "#64748b" },
          ...stAllRegs.map(r => ({ value: r, label: r, color: "#0ea5e9" }))
        ];

        controlsEl.innerHTML = `
          ${buildGraphicDropdown("stTenancy", "st_tenancy", stTenancyFilter, tenancyOpts, "#c74634")}
          ${stTenancyFilter !== "ALL" ? buildGraphicDropdown("stRegion", "st_region", stRegionFilter, stRegionOpts, "#0ea5e9") : ""}
          <input type="text" class="filter-input" id="stSearchBox" placeholder="Search volume, bucket, FS..." value="${escapeHtml(stSearchFilter)}" oninput="stSearchFilter=this.value; renderStorageBodyOnly(false);" />
          <button type="button" class="btn-primary" onclick="syncStorageNow()" ${isStorageSyncing ? "disabled" : ""}>
            ${isStorageSyncing ? "Syncing Storage..." : "Sync Storage"}
          </button>
        `;
      }

      const tabsEl = document.getElementById("stTabsBar");
      if (tabsEl) {
        const countMap = {
          block_storage: summary.block_storage || 0,
          file_storage: summary.file_storage || 0,
          object_storage: summary.object_storage || 0
        };
        tabsEl.innerHTML = STORAGE_TABS.map(tab => `
          <button type="button" class="net-tab ${activeStorageTab === tab.id ? "active" : ""}" data-tab="${tab.id}" onclick="setStorageTab('${tab.id}')">
            ${tabIconSvg(tab.id)}<span>${escapeHtml(tab.label)}</span>
            <span class="tab-count">${countMap[tab.id] || 0}</span>
          </button>
        `).join("");
      }

      const toolbarEl = document.getElementById("stFilterToolbar");
      if (toolbarEl) {
        if (ociTenancies.length === 0) {
          toolbarEl.innerHTML = "";
        } else {
          const compsDef = getActiveStorageComponents();
          const allCompItems = compsDef.flatMap(c => storageData[c.key] || []).filter(x => {
            if (stTenancyFilter !== "ALL" && x.tenancy_id !== stTenancyFilter) return false;
            if (stRegionFilter !== "ALL" && x.region !== stRegionFilter) return false;
            return true;
          });
          const compNames = Array.from(new Set(allCompItems.map(x => x.compartment_name).filter(Boolean))).sort();
          const compOpts = [
            { value: "ALL", label: "All Compartments", color: "var(--comp-accent)" },
            ...compNames.map(c => ({ value: c, label: c, color: "var(--comp-accent)" }))
          ];

          const typePills = [
            `<button type="button" class="gw-pill ${stComponentTypeFilter === "ALL" ? "active" : ""}" onclick="stComponentTypeFilter='ALL'; renderStorageControlsAndBody(false);">All Components</button>`,
            ...compsDef.map(c => {
              const cnt = filterStorageList(storageData[c.key] || []).length;
              return `<button type="button" class="gw-pill ${stComponentTypeFilter === c.key ? "active" : ""}" onclick="stComponentTypeFilter='${c.key}'; renderStorageControlsAndBody(false);">${escapeHtml(c.label)} (${cnt})</button>`;
            })
          ].join("");

          toolbarEl.innerHTML = `
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              ${compNames.length > 1 ? buildGraphicDropdown("stComp", "st_compartment", stCompartmentFilter, compOpts, "var(--comp-accent)") : ""}
              <div class="gw-filter-bar">${typePills}</div>
            </div>
            <div style="display:flex;align-items:center;gap:6px;">
              <button type="button" class="btn-secondary" onclick="expandAllStorage()">Expand All</button>
              <button type="button" class="btn-secondary" onclick="collapseAllStorage()">Collapse All</button>
            </div>
          `;
        }
      }

      renderStorageBodyOnly(animateBody);
    }

    function renderStorageBodyOnly(animate = false) {
      const target = document.getElementById("stTabBody");
      if (!target) return;
      const animClass = animate ? "animate-stage" : "";

      if (ociTenancies.length === 0) {
        target.innerHTML = `
          <div class="empty-state ${animClass}">
            No Oracle Cloud tenancy onboarded yet.<br/>
            Go to Settings or click the Oracle Cloud logo above to authenticate a tenancy, then sync live storage resources.
          </div>
        `;
        return;
      }

      const defs = getActiveStorageComponents().filter(c => stComponentTypeFilter === "ALL" || stComponentTypeFilter === c.key);
      const sectionCards = defs.map(def => {
        const items = filterStorageList(storageData[def.key] || [], item =>
          `${item.attached_instance || ""} ${item.source_volume_name || ""} ${item.source_group_name || ""} ${item.storage_tier || ""} ${item.subnet_name || ""} ${item.namespace || ""}`
        );
        if (stComponentTypeFilter === "ALL" && items.length === 0) return "";
        if (def.key === "buckets") {
          return renderStorageComponentTable("buckets", items);
        }
        const secKey = `${activeStorageTab}::${def.key}`;
        const isOpen = expandedStorageSections.has(secKey);

        return `
          <div class="vcn-group-card st-section-card ${isOpen ? "expanded" : ""}" data-st-section="${escapeAttr(secKey)}">
            <button type="button" class="vcn-group-header" onclick="toggleStorageSection('${escapeAttr(secKey)}')">
              <div class="vcn-group-left">
                ${chevronSvg()}
                <span class="icon-badge ${def.icon}">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4.03 3 9 3s9-1.34 9-3V5"/></svg>
                </span>
                <span class="vcn-group-title">${escapeHtml(def.label)}</span>
              </div>
              <div class="vcn-group-right">
                <span class="color-pill ${def.color}">${items.length} item(s)</span>
              </div>
            </button>
            <div class="vcn-group-body">
              ${renderStorageComponentTable(def.key, items)}
            </div>
          </div>
        `;
      }).join("");

      target.innerHTML = sectionCards
        ? `<div class="${animClass} vcn-group-list">${sectionCards}</div>`
        : `<div class="empty-state ${animClass}">No active storage resources found matching the current filters.</div>`;
    }

    function formatBytesHuman(bytes) {
      if (bytes === null || bytes === undefined) return "-";
      if (bytes === 0) return "0 B";
      const units = ["B", "KB", "MB", "GB", "TB"];
      let idx = 0;
      let val = Number(bytes);
      while (val >= 1024 && idx < units.length - 1) {
        val /= 1024;
        idx++;
      }
      return `${val.toFixed(2)} ${units[idx]}`;
    }

    function renderStorageComponentTable(compKey, items) {
      if (items.length === 0) {
        return `<div class="empty-state" style="padding:18px;">No records found for this component.</div>`;
      }

      if (compKey === "block_volumes" || compKey === "boot_volumes") {
        const vType = compKey === "block_volumes" ? "Block Volume" : "Boot Volume";
        const rows = items.map(v => `
          <tr>
            <td>${ociMonDotHtml(v.id, v.display_name, vType)} ${escapeHtml(v.display_name)}</td>
            <td><span class="color-pill pill-vcn">${v.size_in_gbs ?? "-"} GB</span></td>
            <td>${v.vpus_per_gb ?? "-"}${v.is_auto_tune_enabled ? " (Auto-Tune)" : ""}</td>
            <td><span class="color-pill ${v.attached_instance === "Unattached" ? "pill-neutral" : "pill-subnet"}">${escapeHtml(v.attached_instance)}</span></td>
            <td>${escapeHtml(v.availability_domain)}</td>
            <td>${v.replicas_count ?? 0}</td>
            <td>${escapeHtml(v.compartment_name)}</td>
            <td>${escapeHtml(v.region)}</td>
            <td>${statePillHtml(v.lifecycle_state)}</td>
          </tr>
        `).join("");
        return `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Size</th><th>VPUs/GB</th><th>Attached Instance</th><th>Availability Domain</th><th>Replicas</th><th>Compartment</th><th>Region</th><th>State</th></tr></thead><tbody>${rows}</tbody></table></div>`;
      }

      if (compKey === "block_volume_backups" || compKey === "boot_volume_backups" || compKey === "volume_group_backups") {
        const rows = items.map(b => `
          <tr>
            <td>${escapeHtml(b.display_name)}</td>
            <td>${escapeHtml(b.source_volume_name || b.source_group_name || "-")}</td>
            <td><span class="color-pill pill-rt">${escapeHtml(b.type)}</span></td>
            <td>${escapeHtml(b.source_type)}</td>
            <td>${b.size_in_gbs ?? "-"} GB (Unique: ${b.unique_size_in_gbs ?? "-"} GB)</td>
            <td>${escapeHtml(formatUtc(b.time_created))}</td>
            <td>${escapeHtml(b.compartment_name)}</td>
            <td>${escapeHtml(b.region)}</td>
            <td>${statePillHtml(b.lifecycle_state)}</td>
          </tr>
        `).join("");
        return `<div class="table-wrap"><table><thead><tr><th>Backup Name</th><th>Source</th><th>Backup Type</th><th>Source Type</th><th>Size</th><th>Created</th><th>Compartment</th><th>Region</th><th>State</th></tr></thead><tbody>${rows}</tbody></table></div>`;
      }

      if (compKey === "block_volume_replicas" || compKey === "boot_volume_replicas" || compKey === "volume_group_replicas") {
        const rows = items.map(r => `
          <tr>
            <td>${escapeHtml(r.display_name)}</td>
            <td>${escapeHtml(r.source_volume_name || r.source_group_name || "-")}</td>
            <td>${r.size_in_gbs ?? "-"} GB</td>
            <td>${r.total_data_transferred_in_gbs !== undefined && r.total_data_transferred_in_gbs !== null ? `${r.total_data_transferred_in_gbs} GB` : (r.member_count !== undefined ? `${r.member_count} member(s)` : "-")}</td>
            <td>${escapeHtml(formatUtc(r.time_last_synced))}</td>
            <td>${escapeHtml(r.availability_domain)}</td>
            <td>${escapeHtml(r.compartment_name)}</td>
            <td>${escapeHtml(r.region)}</td>
            <td>${statePillHtml(r.lifecycle_state)}</td>
          </tr>
        `).join("");
        return `<div class="table-wrap"><table><thead><tr><th>Replica Name</th><th>Source</th><th>Size</th><th>Transferred / Members</th><th>Last Synced</th><th>AD</th><th>Compartment</th><th>Region</th><th>State</th></tr></thead><tbody>${rows}</tbody></table></div>`;
      }

      if (compKey === "volume_groups") {
        const rows = items.map(vg => `
          <tr>
            <td>${ociMonDotHtml(vg.id, vg.display_name, "Volume Group")} ${escapeHtml(vg.display_name)}</td>
            <td>${vg.size_in_gbs ?? "-"} GB</td>
            <td>${vg.volume_count ?? 0} (${(vg.member_names || []).map(escapeHtml).join(", ") || "-"})</td>
            <td>${escapeHtml(vg.availability_domain)}</td>
            <td>${escapeHtml(vg.compartment_name)}</td>
            <td>${escapeHtml(vg.region)}</td>
            <td>${statePillHtml(vg.lifecycle_state)}</td>
          </tr>
        `).join("");
        return `<div class="table-wrap"><table><thead><tr><th>Volume Group Name</th><th>Total Size</th><th>Member Volumes</th><th>AD</th><th>Compartment</th><th>Region</th><th>State</th></tr></thead><tbody>${rows}</tbody></table></div>`;
      }

      if (compKey === "backup_policies") {
        const rows = items.map(p => `
          <tr>
            <td>${escapeHtml(p.display_name)}</td>
            <td><span class="color-pill ${p.policy_scope === "Oracle Defined" ? "pill-vcn" : "pill-sec"}">${escapeHtml(p.policy_scope)}</span></td>
            <td>${escapeHtml(p.destination_region || "-")}</td>
            <td>${(p.schedules || []).length ? p.schedules.map(s => `<span class="color-pill pill-rt">${escapeHtml(s.backup_type)} / ${escapeHtml(s.period)}</span>`).join(" ") : "-"}</td>
            <td>${escapeHtml(p.compartment_name)}</td>
            <td>${escapeHtml(p.region)}</td>
          </tr>
        `).join("");
        return `<div class="table-wrap"><table><thead><tr><th>Policy Name</th><th>Scope</th><th>Destination Region</th><th>Schedules</th><th>Compartment</th><th>Region</th></tr></thead><tbody>${rows}</tbody></table></div>`;
      }

      if (compKey === "file_systems") {
        const rows = items.map(f => `
          <tr>
            <td>${ociMonDotHtml(f.id, f.display_name, "File System")} ${escapeHtml(f.display_name)}</td>
            <td>${f.metered_gb ?? 0} GB</td>
            <td>${escapeHtml(f.availability_domain)}</td>
            <td>${f.is_clone_parent ? "Clone Parent" : "Standard"}</td>
            <td>${escapeHtml(f.quota_enforcement_state || "-")}</td>
            <td>${escapeHtml(f.compartment_name)}</td>
            <td>${escapeHtml(f.region)}</td>
            <td>${statePillHtml(f.lifecycle_state)}</td>
          </tr>
        `).join("");
        return `<div class="table-wrap"><table><thead><tr><th>File System Name</th><th>Metered Size</th><th>AD</th><th>Clone</th><th>Quota State</th><th>Compartment</th><th>Region</th><th>State</th></tr></thead><tbody>${rows}</tbody></table></div>`;
      }

      if (compKey === "mount_targets") {
        const rows = items.map(mt => `
          <tr>
            <td>${ociMonDotHtml(mt.id, mt.display_name, "Mount Target")} ${escapeHtml(mt.display_name)}</td>
            <td><span class="color-pill pill-subnet">${escapeHtml(mt.subnet_name)}</span></td>
            <td>${(mt.private_ips || []).map(ip => `<span class="color-pill pill-neutral">${escapeHtml(ip)}</span>`).join(" ") || "-"}</td>
            <td>${(mt.nsg_names || []).map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") || "-"}</td>
            <td>${(mt.exports || []).map(e => `${escapeHtml(e.file_system_name)} (${escapeHtml(e.path)})`).join("; ") || "None"}</td>
            <td>${escapeHtml(mt.availability_domain)}</td>
            <td>${escapeHtml(mt.compartment_name)}</td>
            <td>${escapeHtml(mt.region)}</td>
            <td>${statePillHtml(mt.lifecycle_state)}</td>
          </tr>
        `).join("");
        return `<div class="table-wrap"><table><thead><tr><th>Mount Target</th><th>Subnet</th><th>Private IPs</th><th>NSGs</th><th>Exports</th><th>AD</th><th>Compartment</th><th>Region</th><th>State</th></tr></thead><tbody>${rows}</tbody></table></div>`;
      }

      if (compKey === "outbound_connectors") {
        const rows = items.map(oc => `
          <tr>
            <td>${escapeHtml(oc.display_name)}</td>
            <td><span class="color-pill pill-rt">${escapeHtml(oc.connector_type)}</span></td>
            <td>${escapeHtml(oc.availability_domain)}</td>
            <td>${escapeHtml(oc.compartment_name)}</td>
            <td>${escapeHtml(oc.region)}</td>
            <td>${statePillHtml(oc.lifecycle_state)}</td>
          </tr>
        `).join("");
        return `<div class="table-wrap"><table><thead><tr><th>Connector Name</th><th>Type</th><th>AD</th><th>Compartment</th><th>Region</th><th>State</th></tr></thead><tbody>${rows}</tbody></table></div>`;
      }

      if (compKey === "snapshot_policies") {
        const rows = items.map(sp => `
          <tr>
            <td>${escapeHtml(sp.display_name)}</td>
            <td>${escapeHtml(sp.policy_prefix)}</td>
            <td>${(sp.schedules || []).map(s => `<span class="color-pill pill-sec">${escapeHtml(s.period)} (${escapeHtml(s.time_zone)})</span>`).join(" ") || "-"}</td>
            <td>${escapeHtml(sp.availability_domain)}</td>
            <td>${escapeHtml(sp.compartment_name)}</td>
            <td>${escapeHtml(sp.region)}</td>
            <td>${statePillHtml(sp.lifecycle_state)}</td>
          </tr>
        `).join("");
        return `<div class="table-wrap"><table><thead><tr><th>Snapshot Policy</th><th>Prefix</th><th>Schedules</th><th>AD</th><th>Compartment</th><th>Region</th><th>State</th></tr></thead><tbody>${rows}</tbody></table></div>`;
      }

      if (compKey === "buckets") {
        return `<div class="vcn-group-list" style="gap:11px;">${items.map(b => {
          const itemKey = `bucket::${b.id}`;
          const isOpen = expandedStorageItems.has(itemKey);
          const visClass = (b.public_access_type || "NoPublicAccess") === "NoPublicAccess" ? "pill-subnet" : "pill-sec";
          return `
            <div class="vcn-group-card st-item-card ${isOpen ? "expanded" : ""}" data-st-item="${escapeAttr(itemKey)}">
              <button type="button" class="vcn-group-header" onclick="toggleStorageItem('${escapeAttr(itemKey)}')">
                <div class="vcn-group-left">
                  ${chevronSvg()}
                  ${ociMonDotHtml(b.id, b.display_name, "Bucket")}
                  <span class="icon-badge icon-gw">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4.03 3 9 3s9-1.34 9-3V5"/></svg>
                  </span>
                  <span class="vcn-group-title">${escapeHtml(b.display_name)}</span>
                  <span class="color-pill ${b.storage_tier === "Archive" ? "pill-sec" : "pill-gw"}">${escapeHtml(b.storage_tier || "Standard")}</span>
                </div>
                <div class="vcn-group-right">
                  <span class="color-pill pill-neutral">${escapeHtml(b.namespace || "-")}</span>
                  <span class="color-pill ${visClass}">${escapeHtml(b.public_access_type || "NoPublicAccess")}</span>
                  <span class="color-pill pill-vcn">${b.approximate_count ?? (b.objects || []).length} obj (${formatBytesHuman(b.approximate_size)})</span>
                  <span class="color-pill pill-comp">${escapeHtml(b.compartment_name || "-")}</span>
                  <span class="color-pill pill-rt">${escapeHtml(b.region || "-")}</span>
                </div>
              </button>
              <div class="vcn-group-body" data-bucket-body="${escapeAttr(b.id)}">
                ${renderBucketInnerContent(b)}
              </div>
            </div>
          `;
        }).join("")}</div>`;
      }

      if (compKey === "private_endpoints") {
        const rows = items.map(pe => `
          <tr>
            <td>${escapeHtml(pe.display_name)}</td>
            <td>${escapeHtml(pe.prefix)}</td>
            <td><span class="color-pill pill-subnet">${escapeHtml(pe.subnet_name)}</span></td>
            <td><span class="color-pill pill-neutral">${escapeHtml(pe.private_endpoint_ip)}</span></td>
            <td>${(pe.nsg_names || []).map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") || "-"}</td>
            <td>${(pe.access_targets || []).map(escapeHtml).join(", ") || "-"}</td>
            <td>${escapeHtml(pe.fqdn || "-")}</td>
            <td>${escapeHtml(pe.compartment_name)}</td>
            <td>${escapeHtml(pe.region)}</td>
            <td>${statePillHtml(pe.lifecycle_state)}</td>
          </tr>
        `).join("");
        return `<div class="table-wrap"><table><thead><tr><th>Private Endpoint</th><th>Prefix</th><th>Subnet</th><th>Private IP</th><th>NSGs</th><th>Access Targets</th><th>FQDN</th><th>Compartment</th><th>Region</th><th>State</th></tr></thead><tbody>${rows}</tbody></table></div>`;
      }

      return "";
    }

