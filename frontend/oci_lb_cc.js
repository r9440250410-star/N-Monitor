// Extracted OCI UI module: oci_lb_cc.js
    function renderLbModule(container, stageClass) {
      const syncInfo = lbData.sync_info || {};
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
            <div class="sync-controls" id="lbSyncControlsBar"></div>
          </div>
          <div class="net-tabs" id="lbTabsBar"></div>
          <div class="tab-toolbar" id="lbFilterToolbar"></div>
          <div id="lbTabBody" style="flex:1;display:flex;flex-direction:column;"></div>
        </div>
      `;

      renderLbControlsAndBody(false);
    }

    function getActiveLbDataset() {
      return activeLbTab === "application_lbs"
        ? (lbData.application_lbs || [])
        : (lbData.network_lbs || []);
    }

    function filterLbList(items) {
      const q = lbSearchFilter.trim().toLowerCase();
      return (items || []).filter(item => {
        if (lbTenancyFilter !== "ALL" && item.tenancy_id !== lbTenancyFilter) return false;
        if (lbRegionFilter !== "ALL" && item.region !== lbRegionFilter) return false;
        if (lbCompartmentFilter !== "ALL" && item.compartment_name !== lbCompartmentFilter) return false;
        if (lbVcnFilter !== "ALL") {
          const itemVcns = item.vcn_names || (item.vcn_name ? [item.vcn_name] : []);
          if (!itemVcns.includes(lbVcnFilter)) return false;
        }
        if (lbSubnetFilter !== "ALL") {
          const itemSubs = item.subnet_names || (item.subnet_name ? [item.subnet_name] : []);
          if (!itemSubs.includes(lbSubnetFilter)) return false;
        }
        if (lbNameFilter !== "ALL" && item.display_name !== lbNameFilter) return false;
        if (lbStateFilter !== "ALL" && item.lifecycle_state !== lbStateFilter) return false;
        if (!q) return true;
        const ipTxt = (item.ip_addresses || []).map(i => i.ip_address).join(" ");
        const vcnTxt = (item.vcn_names || [item.vcn_name || ""]).join(" ");
        const subTxt = (item.subnet_names || [item.subnet_name || ""]).join(" ");
        const txt = [
          item.display_name,
          item.access_type,
          item.compartment_name,
          item.region,
          item.health_status,
          ipTxt,
          vcnTxt,
          subTxt
        ].join(" ").toLowerCase();
        return txt.includes(q);
      });
    }

    function renderLbControlsAndBody(animateBody) {
      const summary = lbData.summary || {};

      const controlsEl = document.getElementById("lbSyncControlsBar");
      if (controlsEl) {
        const tenancyOpts = [
          { value: "ALL", label: "All Tenancies", color: "#64748b" },
          ...ociTenancies.map(t => ({ value: t.id, label: t.tenancy_name || "Tenancy", color: "#c74634" }))
        ];
        const allItems = [...(lbData.application_lbs || []), ...(lbData.network_lbs || [])];
        const allRegs = Array.from(new Set(allItems.map(x => x.region).filter(Boolean))).sort();
        const regionOpts = [
          { value: "ALL", label: "All Regions", color: "#64748b" },
          ...allRegs.map(r => ({ value: r, label: r, color: "#0ea5e9" }))
        ];

        const lbAllRegs = getOciTenancyRegions(lbTenancyFilter, [...(lbData.application_lbs || []), ...(lbData.network_lbs || [])]);
        const lbRegionOpts = [
          { value: "ALL", label: "All Regions", color: "#64748b" },
          ...lbAllRegs.map(r => ({ value: r, label: r, color: "#0ea5e9" }))
        ];

        controlsEl.innerHTML = `
          ${buildGraphicDropdown("lbTenancy", "lb_tenancy", lbTenancyFilter, tenancyOpts, "#c74634")}
          ${lbTenancyFilter !== "ALL" ? buildGraphicDropdown("lbRegion", "lb_region", lbRegionFilter, lbRegionOpts, "#0ea5e9") : ""}
          <input type="text" class="filter-input" id="lbSearchBox" placeholder="Search LB, IP, VCN..." value="${escapeHtml(lbSearchFilter)}" oninput="lbSearchFilter=this.value; renderLbBodyOnly(false);" />
          <button type="button" class="btn-primary" onclick="syncLbNow()" ${isLbSyncing ? "disabled" : ""}>
            ${isLbSyncing ? "Syncing Load Balancers..." : "Sync Load Balancers"}
          </button>
        `;
      }

      const tabsEl = document.getElementById("lbTabsBar");
      if (tabsEl) {
        const countMap = {
          application_lbs: summary.application_lbs || 0,
          network_lbs: summary.network_lbs || 0
        };
        tabsEl.innerHTML = LB_TABS.map(tab => `
          <button type="button" class="net-tab ${activeLbTab === tab.id ? "active" : ""}" data-tab="${tab.id}" onclick="setLbTab('${tab.id}')">
            ${tabIconSvg(tab.id)}<span>${escapeHtml(tab.label)}</span>
            <span class="tab-count">${countMap[tab.id] || 0}</span>
          </button>
        `).join("");
      }

      const toolbarEl = document.getElementById("lbFilterToolbar");
      if (toolbarEl) {
        if (ociTenancies.length === 0) {
          toolbarEl.innerHTML = "";
        } else {
          const tabItems = getActiveLbDataset().filter(x => {
            if (lbTenancyFilter !== "ALL" && x.tenancy_id !== lbTenancyFilter) return false;
            if (lbRegionFilter !== "ALL" && x.region !== lbRegionFilter) return false;
            return true;
          });
          const comps = Array.from(new Set(tabItems.map(x => x.compartment_name).filter(Boolean))).sort();
          const compOpts = [
            { value: "ALL", label: "All Compartments", color: "var(--comp-accent)" },
            ...comps.map(c => ({ value: c, label: c, color: "var(--comp-accent)" }))
          ];
          const names = Array.from(new Set(
            tabItems
              .filter(x => lbCompartmentFilter === "ALL" || x.compartment_name === lbCompartmentFilter)
              .map(x => x.display_name)
              .filter(Boolean)
          )).sort();
          const nameOpts = [
            { value: "ALL", label: "All Load Balancers", color: "var(--vcn-accent)" },
            ...names.map(n => ({ value: n, label: n, color: "var(--vcn-accent)" }))
          ];
          const states = Array.from(new Set(tabItems.map(x => x.lifecycle_state).filter(Boolean))).sort();
          const stateOpts = [
            { value: "ALL", label: "All States", color: "#16a34a" },
            ...states.map(s => ({ value: s, label: s, color: s === "ACTIVE" ? "#16a34a" : "#64748b" }))
          ];

          const lbVcns = Array.from(new Set(
            tabItems.flatMap(x => x.vcn_names || (x.vcn_name ? [x.vcn_name] : [])).filter(s => s && s !== "-")
          )).sort();
          const lbVcnOpts = [
            { value: "ALL", label: "All VCNs", color: "var(--vcn-accent)" },
            ...lbVcns.map(v => ({ value: v, label: v, color: "var(--vcn-accent)" }))
          ];
          const lbSubnets = Array.from(new Set(
            tabItems
              .filter(x => lbVcnFilter === "ALL" || (x.vcn_names || (x.vcn_name ? [x.vcn_name] : [])).includes(lbVcnFilter))
              .flatMap(x => x.subnet_names || (x.subnet_name ? [x.subnet_name] : []))
              .filter(s => s && s !== "-")
          )).sort();
          const lbSubnetOpts = [
            { value: "ALL", label: "All Subnets", color: "var(--subnet-accent)" },
            ...lbSubnets.map(s => ({ value: s, label: s, color: "var(--subnet-accent)" }))
          ];

          toolbarEl.innerHTML = `
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              ${comps.length > 1 ? buildGraphicDropdown("lbComp", "lb_compartment", lbCompartmentFilter, compOpts, "var(--comp-accent)") : ""}
              ${buildGraphicDropdown("lbVcn", "lb_vcn", lbVcnFilter, lbVcnOpts, "var(--vcn-accent)")}
              ${buildGraphicDropdown("lbSubnet", "lb_subnet", lbSubnetFilter, lbSubnetOpts, "var(--subnet-accent)")}
              ${names.length > 1 ? buildGraphicDropdown("lbName", "lb_name", lbNameFilter, nameOpts, "var(--vcn-accent)") : ""}
              ${states.length > 1 ? buildGraphicDropdown("lbState", "lb_state", lbStateFilter, stateOpts, "#16a34a") : ""}
            </div>
            <div style="display:flex;align-items:center;gap:6px;">
              <button type="button" class="btn-secondary" onclick="expandAllLb()">Expand All</button>
              <button type="button" class="btn-secondary" onclick="collapseAllLb()">Collapse All</button>
            </div>
          `;
        }
      }

      renderLbBodyOnly(animateBody);
    }

    function renderLbBodyOnly(animate = false) {
      const target = document.getElementById("lbTabBody");
      if (!target) return;
      const animClass = animate ? "animate-stage" : "";

      if (ociTenancies.length === 0) {
        target.innerHTML = `
          <div class="empty-state ${animClass}">
            No Oracle Cloud tenancy onboarded yet.<br/>
            Go to Settings or click the Oracle Cloud logo above to authenticate a tenancy, then sync live load balancers.
          </div>
        `;
        return;
      }

      const items = filterLbList(getActiveLbDataset());
      if (items.length === 0) {
        const label = activeLbTab === "application_lbs" ? "Application Load Balancers" : "Network Load Balancers";
        target.innerHTML = `<div class="empty-state ${animClass}">No ${label} found for the current filter. Click Sync Now to fetch from Oracle Cloud.</div>`;
        return;
      }

      const cards = items.map(lb => activeLbTab === "application_lbs" ? renderAlbCard(lb) : renderNlbCard(lb)).join("");
      target.innerHTML = `<div class="${animClass} vcn-group-list">${cards}</div>`;
    }

    function renderAlbCard(lb) {
      const key = `alb::${lb.id}`;
      const isOpen = expandedLbItems.has(key);
      const ips = lb.ip_addresses || [];
      const ipLabels = ips.map(i => `${i.ip_address} (${i.is_public ? "Public" : "Private"})`);
      const primaryIp = ips.length ? ips[0].ip_address : "-";
      const vcnText = (lb.vcn_names || []).join(", ") || "-";
      const subText = (lb.subnet_names || []).join(", ") || "-";
      const shapeText = lb.min_bandwidth_mbps !== null && lb.max_bandwidth_mbps !== null
        ? `${lb.shape_name} (${lb.min_bandwidth_mbps}-${lb.max_bandwidth_mbps} Mbps)`
        : lb.shape_name;

      const kvRow = (label, val) => `
        <div class="line-kv-row">
          <span class="line-kv-label">${label}</span>
          <span class="line-kv-val">${val}</span>
        </div>
      `;

      const _listenerProtoLabel = l => {
        const rawP = String(l.protocol || "-").toUpperCase();
        const hasSsl = !!((l.ssl_certificates && l.ssl_certificates.length) || l.ssl_certificate_name);
        if (rawP === "HTTP" && hasSsl) return "HTTPS";
        if (hasSsl && !rawP.includes("SSL") && !rawP.includes("TLS")) return `${rawP} (SSL)`;
        return rawP;
      };
      const listeners = lb.listeners || [];
      const listenerItemsHtml = listeners.length === 0
        ? `<div class="lb-listener-row" style="color:var(--text-muted);font-size:16.1px;">No listeners configured.</div>`
        : listeners.map((l, idx) => {
            const effProto = _listenerProtoLabel(l);
            const certPills = (l.ssl_certificates || []).map(renderOciCertPillHtml).filter(Boolean).join(" ");
            const extra = [
              (!certPills && l.ssl_certificate_name) ? `SSL: ${escapeHtml(l.ssl_certificate_name)}` : "",
              l.hostname_names?.length ? `Hosts: ${l.hostname_names.map(escapeHtml).join(", ")}` : "",
              l.path_route_set_name ? `PathRoute: ${escapeHtml(l.path_route_set_name)}` : "",
              l.routing_policy_name ? `Routing: ${escapeHtml(l.routing_policy_name)}` : "",
              l.rule_set_names?.length ? `Rules: ${l.rule_set_names.map(escapeHtml).join(", ")}` : ""
            ].filter(Boolean).join(" · ");
            return `
              <div class="lb-listener-row">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                  <span class="color-pill pill-subnet">LISTENER L${idx + 1}</span>
                  <span style="color:var(--text-primary);font-size:17.3px;">${escapeHtml(l.name)}</span>
                  <span class="color-pill ${effProto.includes("HTTPS") || effProto.includes("SSL") ? "pill-sec" : "pill-vcn"}">${escapeHtml(effProto)} : ${l.port ?? "-"}</span>
                  ${certPills}
                </div>
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:16.1px;">
                  <span style="color:var(--text-muted);">Routes ➔</span>
                  <span class="color-pill pill-rt">Backend Set: ${escapeHtml(l.default_backend_set_name)}</span>
                  ${extra ? `<span class="color-pill pill-neutral">${extra}</span>` : ""}
                  <span class="color-pill pill-neutral">Timeout: ${l.idle_timeout ?? "-"} s</span>
                </div>
              </div>
            `;
          }).join("");

      const backendSets = lb.backend_sets || [];
      const totalBackends = backendSets.reduce((acc, bs) => acc + (bs.backends || []).length, 0);
      const bsBlocks = backendSets.length === 0
        ? `<div class="empty-state" style="padding:14px;">No backend sets configured.</div>`
        : backendSets.map((bs, bsIdx) => {
            const hc = bs.health_checker || {};
            const beTable = (bs.backends || []).length === 0
              ? `<div style="padding:12px;color:var(--text-muted);font-size:15px;background:var(--bg-surface);border-top:1px solid var(--border-color);">No backends in this backend set.</div>`
              : `<div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>IP Address</th>
                        <th>Port</th>
                        <th>Weight</th>
                        <th>Offline</th>
                        <th>Backup</th>
                        <th>Drain Status</th>
                        <th>Health</th>
                      </tr>
                    </thead>
                    <tbody>
                      ${bs.backends.map(be => {
                        const st = (be.health_status || "UNKNOWN").toUpperCase();
                        const dotColor = st === "OK" ? "#16a34a" : (st === "WARNING" ? "#d97706" : ((st === "CRITICAL" || st === "ERROR") ? "#dc2626" : "#94a3b8"));
                        return `
                          <tr>
                            <td style="white-space:nowrap;"><span class="dot-indicator" style="background:${dotColor};margin-right:6px;"></span>${escapeHtml(be.ip_address || "-")}</td>
                            <td>${be.port ?? "-"}</td>
                            <td>${be.weight ?? 1}</td>
                            <td>${be.offline ? "True" : "False"}</td>
                            <td>${be.backup ? "True" : "False"}</td>
                            <td>${be.drain ? "Draining" : "-"}</td>
                            <td>${lbHealthPillHtml(be.health_status)}</td>
                          </tr>
                        `;
                      }).join("")}
                    </tbody>
                  </table>
                </div>`;
            return `
              <div class="lb-bs-pool-card">
                <div class="line-section-head">
                  <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                    <span class="color-pill pill-rt">BACKEND SET ${bsIdx + 1}</span>
                    <span style="color:var(--rt-accent);">${escapeHtml(bs.name)}</span>
                    <span class="color-pill pill-neutral">Policy: ${escapeHtml(bs.policy)}</span>
                    <span class="color-pill pill-subnet">Health Check: ${escapeHtml(hc.protocol || "-")}:${hc.port ?? "-"} ${hc.url_path ? escapeHtml(hc.url_path) : ""}</span>
                  </div>
                  <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
                    ${bs.ssl_enabled ? `<span class="color-pill pill-sec">SSL</span>` : ""}
                    ${(bs.ssl_certificates || []).map(renderOciCertPillHtml).filter(Boolean).join(" ")}
                    ${bs.session_persistence ? `<span class="color-pill pill-gw">Session Persistence</span>` : ""}
                    ${lbHealthPillHtml(bs.health_status)}
                  </div>
                </div>
                ${beTable}
              </div>
            `;
          }).join("");

      const waf = lb.waf || {};
      const wafEnabled = !!waf.enabled;
      const wafLabel = wafEnabled
        ? `Protected (${waf.firewall_name || "WAF"}${waf.policy_name ? ` · Policy: ${waf.policy_name}` : ""}${(waf.protections_configured || []).length ? ` · ${waf.protections_configured.join(", ")}` : ""})`
        : "Not Attached";
      const curLbTab = (window.lbInnerTab || {})[key] || "details";
      const routingCount = (lb.routing_policies || []).length + (lb.path_route_sets || []).length + (lb.rule_sets || []).length;
      const certsCount = (lb.certificates || []).length;

      let albPanelHtml = "";
      if (curLbTab === "details") {
        albPanelHtml = `
          <div class="line-stack">
            ${renderLbFlowBarHtml(lb, ipLabels.join(", "), vcnText, subText)}
            <div class="lb-two-col">
              <div class="line-section inst-card-net">
                <div class="line-section-head"><span style="color:var(--vcn-accent);">Network &amp; Endpoints</span></div>
                <div class="line-kv-list">
                  ${kvRow("VIP IP Addresses", ipLabels.length ? ipLabels.map(escapeHtml).join(", ") : "-")}
                  ${kvRow("VCN / Subnet", `${escapeHtml(vcnText)} / ${escapeHtml(subText)}`)}
                  ${kvRow("NSGs Attached", (lb.nsg_names || []).length ? lb.nsg_names.map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") : "None")}
                  ${kvRow("IP Mode", escapeHtml(lb.ip_mode || "-"))}
                </div>
              </div>
              <div class="line-section inst-card-place">
                <div class="line-section-head"><span style="color:var(--comp-accent);">Configuration, Governance &amp; WAF</span></div>
                <div class="line-kv-list">
                  ${kvRow("Shape &amp; Bandwidth", escapeHtml(shapeText))}
                  ${kvRow("WAF Status", `<span class="status-pill ${wafEnabled ? "status-enabled" : "status-disabled"}">${wafEnabled ? "Protected" : "Not Attached"}</span>${wafEnabled ? ` <span style="margin-left:6px;">${escapeHtml(wafLabel)}</span>` : ""}`)}
                  ${kvRow("Delete Protection / Req ID", `${lb.is_delete_protection_enabled ? "Enabled" : "Disabled"} / ${lb.is_request_id_enabled ? "Enabled" : "Disabled"}`)}
                  ${kvRow("Compartment / Region", `${escapeHtml(lb.compartment_name)} / ${escapeHtml(lb.region)}`)}
                  ${kvRow("Created", escapeHtml(formatUtc(lb.time_created)))}
                </div>
              </div>
            </div>
          </div>`;
      } else if (curLbTab === "listeners") {
        albPanelHtml = `
          <div class="lb-listeners-box">
            <div class="line-section-head">
              <span style="color:var(--subnet-accent);">Listeners (Frontend Entry Points)</span>
              <span class="color-pill pill-subnet">${listeners.length} Listener(s)</span>
            </div>
            <div>${listenerItemsHtml}</div>
          </div>`;
      } else if (curLbTab === "backends") {
        albPanelHtml = `
          <div class="lb-backends-box">
            <div class="line-section-head">
              <span style="color:var(--rt-accent);">Backend Sets &amp; Backend Targets</span>
              <span class="color-pill pill-rt">${backendSets.length} Backend Set(s) · ${totalBackends} Target(s)</span>
            </div>
            <div style="padding:10px;display:flex;flex-direction:column;gap:10px;">${bsBlocks}</div>
          </div>`;
      } else if (curLbTab === "routing") {
        albPanelHtml = `
          <div class="lb-routing-box">
            <div class="line-section-head">
              <span style="color:var(--sec-accent);">Routing Policies, Path Routes &amp; Rule Sets</span>
              <span class="color-pill pill-sec">${(lb.routing_policies || []).length} Policy · ${(lb.path_route_sets || []).length} Path Set · ${(lb.rule_sets || []).length} Rule Set</span>
            </div>
            <div style="padding:10px;display:flex;flex-direction:column;gap:10px;">
              ${(lb.routing_policies || []).length ? lb.routing_policies.map(rp => `
                <div class="lb-bs-pool-card">
                  <div class="line-section-head" style="background:var(--bg-card-tint);">
                    <span style="color:var(--sec-accent);">${escapeHtml(rp.name)}</span>
                    <span class="color-pill pill-sec">${rp.rules_count ?? (rp.rules || []).length} Rule(s)</span>
                  </div>
                  <div class="table-wrap">
                    <table>
                      <thead><tr><th>Rule Name</th><th>Match Condition / Expression</th><th>Target Backend Set</th></tr></thead>
                      <tbody>
                        ${(rp.rules || []).length ? rp.rules.map(rule => `
                          <tr>
                            <td>${escapeHtml(rule.name || "-")}</td>
                            <td style="word-break:break-word;">${escapeHtml(rule.condition || "Always / Default")}</td>
                            <td><span class="color-pill pill-rt">${escapeHtml(((rule.actions || []).map(a => a.backend_set_name || a.name).filter(Boolean).join(", ")) || "-")}</span></td>
                          </tr>
                        `).join("") : `<tr><td colspan="3" style="color:var(--text-muted);">Routing policy attached with ${rp.rules_count || 0} rule(s).</td></tr>`}
                      </tbody>
                    </table>
                  </div>
                </div>
              `).join("") : ""}
              ${(lb.path_route_sets || []).length ? lb.path_route_sets.map(prs => `
                <div class="lb-bs-pool-card">
                  <div class="line-section-head" style="background:var(--bg-card-tint);">
                    <span style="color:var(--vcn-accent);">Path Route Set: ${escapeHtml(prs.name)}</span>
                    <span class="color-pill pill-vcn">${prs.routes_count ?? (prs.path_routes || []).length} Path Route(s)</span>
                  </div>
                  <div class="table-wrap">
                    <table>
                      <thead><tr><th>Match Type</th><th>URI Path Prefix</th><th>Target Backend Set</th></tr></thead>
                      <tbody>
                        ${(prs.path_routes || []).length ? prs.path_routes.map(pr => `
                          <tr>
                            <td><span class="color-pill pill-neutral">${escapeHtml(pr.match_type || "EXACT_MATCH")}</span></td>
                            <td>${escapeHtml(pr.path || "/")}</td>
                            <td><span class="color-pill pill-rt">${escapeHtml(pr.backend_set_name || "-")}</span></td>
                          </tr>
                        `).join("") : `<tr><td colspan="3" style="color:var(--text-muted);">Path route set attached (${prs.routes_count || 0} routes).</td></tr>`}
                      </tbody>
                    </table>
                  </div>
                </div>
              `).join("") : ""}
              ${(lb.rule_sets || []).length ? lb.rule_sets.map(rs => `
                <div class="lb-bs-pool-card">
                  <div class="line-section-head" style="background:var(--bg-card-tint);">
                    <span style="color:var(--gw-accent);">Rule Set: ${escapeHtml(rs.name)}</span>
                    <span class="color-pill pill-gw">${rs.items_count ?? (rs.items || []).length} Rule Item(s)</span>
                  </div>
                  <div class="table-wrap">
                    <table>
                      <thead><tr><th>Action</th><th>Details / Header / Redirect Target</th></tr></thead>
                      <tbody>
                        ${(rs.items || []).length ? rs.items.map(it => `
                          <tr>
                            <td><span class="color-pill pill-gw">${escapeHtml(it.action || "-")}</span></td>
                            <td style="word-break:break-word;">${escapeHtml(it.details || [it.header, it.value, it.prefix, it.suffix, it.redirect_uri].filter(Boolean).join(" ") || "-")}</td>
                          </tr>
                        `).join("") : `<tr><td colspan="2" style="color:var(--text-muted);">Rule set attached (${rs.items_count || 0} items).</td></tr>`}
                      </tbody>
                    </table>
                  </div>
                </div>
              `).join("") : ""}
              ${!routingCount ? `
                <div class="table-wrap">
                  <table>
                    <thead><tr><th>Routing Mode</th><th>Listener Entry Point</th><th>Default Target Backend Set</th></tr></thead>
                    <tbody>
                      ${listeners.length ? listeners.map(l => `
                        <tr>
                          <td><span class="color-pill pill-neutral">Default Listener Routing</span></td>
                          <td><span class="color-pill pill-subnet">${escapeHtml(_listenerProtoLabel(l))}:${l.port || "-"}</span> ${escapeHtml(l.name)}</td>
                          <td><span class="color-pill pill-rt">${escapeHtml(l.default_backend_set_name || "-")}</span></td>
                        </tr>
                      `).join("") : `<tr><td colspan="3" style="color:var(--text-muted);">No routing rules configured.</td></tr>`}
                    </tbody>
                  </table>
                </div>
              ` : ""}
              ${lb.hostnames?.length ? `<div class="line-kv-list" style="border:1px solid var(--border-color);border-radius:7px;">${kvRow("Hostnames", lb.hostnames.map(h => `${escapeHtml(h.name)} (${escapeHtml(h.hostname)})`).join(", "))}</div>` : ""}
            </div>
          </div>`;
      } else if (curLbTab === "certificates") {
        albPanelHtml = certsCount
          ? renderOciCertsTableHtml(lb.certificates)
          : `<div class="empty-state" style="padding:16px;">No SSL/TLS certificates attached to this Application Load Balancer.</div>`;
      } else if (curLbTab === "metrics") {
        albPanelHtml = renderOciMetricsTabHtml("alb", lb.id, "oci_lbaas");
      }

      return `
        <div class="vcn-group-card lb-flat-card lb-card-alb ${isOpen ? "expanded" : ""}" data-lb-item="${escapeAttr(key)}">
          <button type="button" class="vcn-group-header" onclick="toggleLbItem('${escapeAttr(key)}')">
            <div class="vcn-group-left">
              ${chevronSvg()}
              ${ociMonDotHtml(lb.id, lb.display_name, "Application LB")}
              <span class="icon-badge icon-gw">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="12" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5v9M12 12H5v4.5M12 12h7v4.5"/></svg>
              </span>
              <span class="vcn-group-title">${escapeHtml(lb.display_name)}</span>
              <span class="color-pill ${lb.is_private ? "pill-neutral" : "pill-gw"}">${escapeHtml(lb.access_type)}</span>
              <span class="color-pill pill-rt">${escapeHtml(shapeText)}</span>
              <span class="color-pill pill-neutral">${listeners.length} Listener · ${totalBackends} Backend</span>
            </div>
            <div class="vcn-group-right">
              ${primaryIp !== "-" ? `<span class="color-pill pill-neutral">VIP: ${escapeHtml(primaryIp)}</span>` : ""}
              <span class="color-pill pill-vcn">VCN: ${escapeHtml(vcnText)}</span>
              <span class="color-pill pill-subnet">Subnet: ${escapeHtml(subText)}</span>
              <span class="status-pill ${wafEnabled ? "status-enabled" : "status-disabled"}">WAF: ${wafEnabled ? "Protected" : "Off"}</span>
              <span class="color-pill pill-comp">${escapeHtml(lb.compartment_name)}</span>
              ${lbHealthPillHtml(lb.health_status)}
              ${statePillHtml(lb.lifecycle_state)}
            </div>
          </button>
          <div class="vcn-group-body">
            <div class="inner-tabs" style="margin-bottom:10px;">
              <button type="button" class="inner-tab ${curLbTab === "details" ? "active" : ""}" onclick="event.stopPropagation(); window.lbInnerTab=window.lbInnerTab||{}; window.lbInnerTab['${escapeAttr(key)}']='details'; renderLbBodyOnly(false);">Details</button>
              <button type="button" class="inner-tab ${curLbTab === "listeners" ? "active" : ""}" onclick="event.stopPropagation(); window.lbInnerTab=window.lbInnerTab||{}; window.lbInnerTab['${escapeAttr(key)}']='listeners'; renderLbBodyOnly(false);">Listeners <span class="tab-count">${listeners.length}</span></button>
              <button type="button" class="inner-tab ${curLbTab === "backends" ? "active" : ""}" onclick="event.stopPropagation(); window.lbInnerTab=window.lbInnerTab||{}; window.lbInnerTab['${escapeAttr(key)}']='backends'; renderLbBodyOnly(false);">Backend Sets &amp; Backends <span class="tab-count">${totalBackends}</span></button>
              <button type="button" class="inner-tab ${curLbTab === "routing" ? "active" : ""}" onclick="event.stopPropagation(); window.lbInnerTab=window.lbInnerTab||{}; window.lbInnerTab['${escapeAttr(key)}']='routing'; renderLbBodyOnly(false);">Routing &amp; Policies <span class="tab-count">${routingCount}</span></button>
              <button type="button" class="inner-tab ${curLbTab === "certificates" ? "active" : ""}" onclick="event.stopPropagation(); window.lbInnerTab=window.lbInnerTab||{}; window.lbInnerTab['${escapeAttr(key)}']='certificates'; renderLbBodyOnly(false);">Certificates <span class="tab-count">${certsCount}</span></button>
              <button type="button" class="inner-tab ${curLbTab === "metrics" ? "active" : ""}" onclick="event.stopPropagation(); window.lbInnerTab=window.lbInnerTab||{}; window.lbInnerTab['${escapeAttr(key)}']='metrics'; renderLbBodyOnly(false);">Metrics</button>
            </div>
            <div class="tab-panel-smooth">${albPanelHtml}</div>
          </div>
        </div>
      `;
    }

    function renderNlbCard(lb) {
      const key = `nlb::${lb.id}`;
      const isOpen = expandedLbItems.has(key);
      const ips = lb.ip_addresses || [];
      const ipLabels = ips.map(i => `${i.ip_address} (${i.is_public ? "Public" : "Private"}, ${i.ip_version})`);
      const primaryIp = ips.length ? ips[0].ip_address : "-";

      const kvRow = (label, val) => `
        <div class="line-kv-row">
          <span class="line-kv-label">${label}</span>
          <span class="line-kv-val">${val}</span>
        </div>
      `;

      const listeners = lb.listeners || [];
      const listenerItemsHtml = listeners.length === 0
        ? `<div class="lb-listener-row" style="color:var(--text-muted);font-size:16.1px;">No listeners configured.</div>`
        : listeners.map((l, idx) => `
            <div class="lb-listener-row">
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                <span class="color-pill pill-subnet">LISTENER L${idx + 1}</span>
                <span style="color:var(--text-primary);font-size:17.3px;">${escapeHtml(l.name)}</span>
                <span class="color-pill pill-vcn">${escapeHtml(l.protocol)} : ${l.port ?? "-"}</span>
              </div>
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:16.1px;">
                <span style="color:var(--text-muted);">Routes ➔</span>
                <span class="color-pill pill-rt">Backend Set: ${escapeHtml(l.default_backend_set_name)}</span>
                <span class="color-pill pill-neutral">${l.is_ppv2_enabled ? "PPv2 Enabled" : "Standard"}</span>
                <span class="color-pill pill-neutral">TCP: ${l.tcp_idle_timeout ?? "-"}s / UDP: ${l.udp_idle_timeout ?? "-"}s</span>
              </div>
            </div>
          `).join("");

      const backendSets = lb.backend_sets || [];
      const totalBackends = backendSets.reduce((acc, bs) => acc + (bs.backends || []).length, 0);
      const bsBlocks = backendSets.length === 0
        ? `<div class="empty-state" style="padding:14px;">No backend sets configured.</div>`
        : backendSets.map((bs, bsIdx) => {
            const hc = bs.health_checker || {};
            const beTable = (bs.backends || []).length === 0
              ? `<div style="padding:12px;color:var(--text-muted);font-size:15px;background:var(--bg-surface);border-top:1px solid var(--border-color);">No backends in this backend set.</div>`
              : `<div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>IP Address</th>
                        <th>Port</th>
                        <th>Weight</th>
                        <th>Offline</th>
                        <th>Backup</th>
                        <th>Drain Status</th>
                        <th>Health</th>
                      </tr>
                    </thead>
                    <tbody>
                      ${bs.backends.map(be => {
                        const st = (be.health_status || "UNKNOWN").toUpperCase();
                        const dotColor = st === "OK" ? "#16a34a" : (st === "WARNING" ? "#d97706" : ((st === "CRITICAL" || st === "ERROR") ? "#dc2626" : "#94a3b8"));
                        return `
                          <tr>
                            <td style="white-space:nowrap;"><span class="dot-indicator" style="background:${dotColor};margin-right:6px;"></span>${escapeHtml(be.ip_address || "-")}</td>
                            <td>${be.port ?? "-"}</td>
                            <td>${be.weight ?? 1}</td>
                            <td>${be.is_offline ? "True" : "False"}</td>
                            <td>${be.is_backup ? "True" : "False"}</td>
                            <td>${be.is_drain ? "Draining" : "-"}</td>
                            <td>${lbHealthPillHtml(be.health_status)}</td>
                          </tr>
                        `;
                      }).join("")}
                    </tbody>
                  </table>
                </div>`;
            return `
              <div class="lb-bs-pool-card">
                <div class="line-section-head">
                  <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                    <span class="color-pill pill-rt">BACKEND SET ${bsIdx + 1}</span>
                    <span style="color:var(--rt-accent);">${escapeHtml(bs.name)}</span>
                    <span class="color-pill pill-neutral">Policy: ${escapeHtml(bs.policy)}</span>
                    <span class="color-pill pill-subnet">Health Check: ${escapeHtml(hc.protocol || "-")}:${hc.port ?? "-"} ${hc.url_path ? escapeHtml(hc.url_path) : ""}</span>
                  </div>
                  <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
                    ${bs.is_preserve_source ? `<span class="color-pill pill-sec">Preserve Source</span>` : ""}
                    ${bs.is_fail_open ? `<span class="color-pill pill-gw">Fail Open</span>` : ""}
                    ${lbHealthPillHtml(bs.health_status)}
                  </div>
                </div>
                ${beTable}
              </div>
            `;
          }).join("");

      const curNlbTab = (window.lbInnerTab || {})[key] || "details";
      let nlbPanelHtml = "";
      if (curNlbTab === "details") {
        nlbPanelHtml = `
          <div class="line-stack">
            ${renderLbFlowBarHtml(lb, ipLabels.join(", "), lb.vcn_name, lb.subnet_name)}
            <div class="lb-two-col">
              <div class="line-section">
                <div class="line-section-head"><span style="color:var(--vcn-accent);">Network &amp; Endpoints</span></div>
                <div class="line-kv-list">
                  ${kvRow("VIP IP Addresses", ipLabels.length ? ipLabels.map(escapeHtml).join(", ") : "-")}
                  ${kvRow("VCN / Subnet", `${escapeHtml(lb.vcn_name)} / ${escapeHtml(lb.subnet_name)}`)}
                  ${kvRow("NSGs Attached", (lb.nsg_names || []).length ? lb.nsg_names.map(n => `<span class="color-pill pill-nsg">${escapeHtml(n)}</span>`).join(" ") : "None")}
                  ${kvRow("IP Version", escapeHtml(lb.nlb_ip_version || "-"))}
                </div>
              </div>
              <div class="line-section">
                <div class="line-section-head"><span style="color:var(--comp-accent);">Configuration &amp; Governance</span></div>
                <div class="line-kv-list">
                  ${kvRow("Preserve Source / Destination", lb.is_preserve_source_destination ? "Yes" : "No")}
                  ${kvRow("Symmetric Hash", lb.is_symmetric_hash_enabled ? "Yes" : "No")}
                  ${kvRow("Compartment / Region", `${escapeHtml(lb.compartment_name)} / ${escapeHtml(lb.region)}`)}
                  ${kvRow("Created", escapeHtml(formatUtc(lb.time_created)))}
                </div>
              </div>
            </div>
          </div>`;
      } else if (curNlbTab === "listeners") {
        nlbPanelHtml = `
          <div class="lb-listeners-box">
            <div class="line-section-head">
              <span style="color:var(--subnet-accent);">Listeners (Frontend Entry Points)</span>
              <span class="color-pill pill-subnet">${listeners.length} Listener(s)</span>
            </div>
            <div>${listenerItemsHtml}</div>
          </div>`;
      } else if (curNlbTab === "backends") {
        nlbPanelHtml = `
          <div class="lb-backends-box">
            <div class="line-section-head">
              <span style="color:var(--rt-accent);">Backend Sets &amp; Backend Targets</span>
              <span class="color-pill pill-rt">${backendSets.length} Backend Set(s) · ${totalBackends} Target(s)</span>
            </div>
            <div style="padding:10px;display:flex;flex-direction:column;gap:10px;">${bsBlocks}</div>
          </div>`;
      } else if (curNlbTab === "metrics") {
        nlbPanelHtml = renderOciMetricsTabHtml("nlb", lb.id, "oci_nlb");
      }

      return `
        <div class="vcn-group-card lb-flat-card lb-card-nlb ${isOpen ? "expanded" : ""}" data-lb-item="${escapeAttr(key)}">
          <button type="button" class="vcn-group-header" onclick="toggleLbItem('${escapeAttr(key)}')">
            <div class="vcn-group-left">
              ${chevronSvg()}
              ${ociMonDotHtml(lb.id, lb.display_name, "Network LB")}
              <span class="icon-badge icon-vcn">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="12" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5v9M12 12H5v4.5M12 12h7v4.5"/></svg>
              </span>
              <span class="vcn-group-title">${escapeHtml(lb.display_name)}</span>
              <span class="color-pill ${lb.is_private ? "pill-neutral" : "pill-gw"}">${escapeHtml(lb.access_type)}</span>
              <span class="color-pill pill-rt">${escapeHtml(lb.nlb_ip_version)}</span>
              <span class="color-pill pill-neutral">${listeners.length} Listener · ${totalBackends} Backend</span>
            </div>
            <div class="vcn-group-right">
              ${primaryIp !== "-" ? `<span class="color-pill pill-neutral">VIP: ${escapeHtml(primaryIp)}</span>` : ""}
              <span class="color-pill pill-vcn">VCN: ${escapeHtml(lb.vcn_name)}</span>
              <span class="color-pill pill-subnet">Subnet: ${escapeHtml(lb.subnet_name)}</span>
              <span class="color-pill pill-comp">${escapeHtml(lb.compartment_name)}</span>
              ${lbHealthPillHtml(lb.health_status)}
              ${statePillHtml(lb.lifecycle_state)}
            </div>
          </button>
          <div class="vcn-group-body">
            <div class="inner-tabs" style="margin-bottom:10px;">
              <button type="button" class="inner-tab ${curNlbTab === "details" ? "active" : ""}" onclick="event.stopPropagation(); window.lbInnerTab=window.lbInnerTab||{}; window.lbInnerTab['${escapeAttr(key)}']='details'; renderLbBodyOnly(false);">Details</button>
              <button type="button" class="inner-tab ${curNlbTab === "listeners" ? "active" : ""}" onclick="event.stopPropagation(); window.lbInnerTab=window.lbInnerTab||{}; window.lbInnerTab['${escapeAttr(key)}']='listeners'; renderLbBodyOnly(false);">Listeners <span class="tab-count">${listeners.length}</span></button>
              <button type="button" class="inner-tab ${curNlbTab === "backends" ? "active" : ""}" onclick="event.stopPropagation(); window.lbInnerTab=window.lbInnerTab||{}; window.lbInnerTab['${escapeAttr(key)}']='backends'; renderLbBodyOnly(false);">Backend Sets &amp; Backends <span class="tab-count">${totalBackends}</span></button>
              <button type="button" class="inner-tab ${curNlbTab === "metrics" ? "active" : ""}" onclick="event.stopPropagation(); window.lbInnerTab=window.lbInnerTab||{}; window.lbInnerTab['${escapeAttr(key)}']='metrics'; renderLbBodyOnly(false);">Metrics</button>
            </div>
            <div class="tab-panel-smooth">${nlbPanelHtml}</div>
          </div>
        </div>
      `;
    }

    // ==================== CUSTOMER CONNECTIVITY MODULE ====================
    function toggleIpsecItem(key) {
      if (expandedIpsecItems.has(key)) expandedIpsecItems.delete(key);
      else expandedIpsecItems.add(key);
      renderCcBodyOnly(false);
    }

    function toggleIpsecTunnel(key) {
      if (expandedIpsecTunnels.has(key)) expandedIpsecTunnels.delete(key);
      else expandedIpsecTunnels.add(key);
      renderCcBodyOnly(false);
    }

    function expandAllIpsec() {
      const items = filterIpsecList(ccData.ipsec_connections || []);
      items.forEach(ipsc => {
        expandedIpsecItems.add(ipsc.id);
        (ipsc.tunnels || []).forEach(t => expandedIpsecTunnels.add(`${ipsc.id}::${t.id}`));
      });
      renderCcBodyOnly(false);
    }

    function collapseAllIpsec() {
      expandedIpsecItems.clear();
      expandedIpsecTunnels.clear();
      renderCcBodyOnly(false);
    }

    function toggleDrgItem(key, btnEl) {
      const open = !expandedDrgItems.has(key);
      if (open) expandedDrgItems.add(key);
      else expandedDrgItems.delete(key);
      const card = btnEl ? btnEl.closest(".drg-acc") : null;
      if (card) {
        card.classList.toggle("expanded", open);
        return;
      }
      renderCcBodyOnly(false);
    }

    function setDrgInnerTab(drgId, tabKey) {
      drgInnerTab[drgId] = tabKey;
      renderCcBodyOnly(false);
    }

    let expandedDrgDistItems = new Set();
    let expandedDrgRoutingSections = new Set();

    function toggleDrgRoutingSection(drgId, secKey, btnEl) {
      const k = `${drgId}::${secKey}`;
      const open = !expandedDrgRoutingSections.has(k);
      if (open) expandedDrgRoutingSections.add(k);
      else expandedDrgRoutingSections.delete(k);
      const card = btnEl ? btnEl.closest(".drg-acc") : null;
      if (card) {
        card.classList.toggle("expanded", open);
        return;
      }
      renderCcBodyOnly(false);
    }

    function toggleDrgRtRules(rtId, btnEl) {
      const open = !expandedDrgRouteTables.has(rtId);
      if (open) expandedDrgRouteTables.add(rtId);
      else expandedDrgRouteTables.delete(rtId);
      const card = btnEl ? btnEl.closest(".drg-acc") : null;
      if (card) {
        card.classList.toggle("expanded", open);
        return;
      }
      renderCcBodyOnly(false);
    }

    function toggleDrgDistCard(distId, btnEl) {
      const open = !expandedDrgDistItems.has(distId);
      if (open) expandedDrgDistItems.add(distId);
      else expandedDrgDistItems.delete(distId);
      const card = btnEl ? btnEl.closest(".drg-acc") : null;
      if (card) {
        card.classList.toggle("expanded", open);
        return;
      }
      renderCcBodyOnly(false);
    }

    function expandAllDrg() {
      const drgs = filterDrgList(ccData.drgs || []);
      drgs.forEach(d => {
        expandedDrgItems.add(d.id);
        expandedDrgRoutingSections.add(`${d.id}::route_tables`);
        expandedDrgRoutingSections.add(`${d.id}::import_dists`);
        expandedDrgRoutingSections.add(`${d.id}::export_dists`);
        (d.route_tables || []).forEach(rt => expandedDrgRouteTables.add(rt.id));
        (d.route_distributions || []).forEach(ds => expandedDrgDistItems.add(ds.id));
      });
      const cards = document.querySelectorAll("#ccTabBody .drg-acc");
      if (cards.length) {
        cards.forEach(el => el.classList.add("expanded"));
        return;
      }
      renderCcBodyOnly(false);
    }

    function collapseAllDrg() {
      expandedDrgItems.clear();
      expandedDrgRoutingSections.clear();
      expandedDrgRouteTables.clear();
      expandedDrgDistItems.clear();
      const cards = document.querySelectorAll("#ccTabBody .drg-acc");
      if (cards.length) {
        cards.forEach(el => el.classList.remove("expanded"));
        return;
      }
      renderCcBodyOnly(false);
    }

    function filterDrgList(items) {
      const q = ccSearchFilter.trim().toLowerCase();
      return (items || []).filter(d => {
        if (ccTenancyFilter !== "ALL" && d.tenancy_id && d.tenancy_id !== ccTenancyFilter) return false;
        if (ccRegionFilter !== "ALL" && d.region !== ccRegionFilter) return false;
        if (ccCompartmentFilter !== "ALL" && d.compartment_name !== ccCompartmentFilter) return false;
        if (ccStateFilter !== "ALL" && d.lifecycle_state !== ccStateFilter) return false;
        if (!q) return true;
        const attTxt = (d.attachments || []).map(a => `${a.display_name || ""} ${a.network_type || ""} ${a.network_name || ""}`).join(" ");
        const rtTxt = (d.route_tables || []).map(rt => `${rt.display_name || ""} ${(rt.route_rules || []).map(r => `${r.destination} ${r.next_hop_attachment_name}`).join(" ")}`).join(" ");
        const distTxt = (d.route_distributions || []).map(ds => `${ds.display_name || ""} ${ds.distribution_type || ""}`).join(" ");
        return [d.display_name, d.id, d.compartment_name, d.region, d.tenancy_name, attTxt, rtTxt, distTxt]
          .join(" ").toLowerCase().includes(q);
      });
    }

    let drgSubFilter = {};
    function setDrgSubFilter(drgId, kind, val) {
      if (!drgSubFilter[drgId]) drgSubFilter[drgId] = { att: "VCN", routeView: "route_tables", rt: "ALL" };
      drgSubFilter[drgId][kind] = val;
      renderCcBodyOnly(false);
    }

    function drgAttachmentTypeMeta(rawType) {
      const t = String(rawType || "").toUpperCase();
      if (t === "VCN") return { key: "VCN", label: "VCN", pill: "pill-vcn" };
      if (t === "IPSEC_TUNNEL") return { key: "IPSEC_TUNNEL", label: "IPSec Tunnel", pill: "pill-nsg" };
      if (t === "VIRTUAL_CIRCUIT") return { key: "VIRTUAL_CIRCUIT", label: "Virtual Circuit", pill: "pill-comp" };
      if (t === "REMOTE_PEERING_CONNECTION") return { key: "REMOTE_PEERING_CONNECTION", label: "Remote Peering (RPC)", pill: "pill-gw" };
      if (t === "LOOPBACK") return { key: "LOOPBACK", label: "Loopback", pill: "pill-sec" };
      return { key: t || "OTHER", label: t || "Other", pill: "pill-neutral" };
    }

    function drgProvenanceLabel(prov) {
      const p = String(prov || "").toUpperCase();
      if (p === "STATIC") return "Static";
      if (p === "VCN") return "VCN";
      if (p === "IPSEC_TUNNEL") return "IPSec Tunnel";
      if (p === "VIRTUAL_CIRCUIT") return "Virtual Circuit";
      if (p === "REMOTE_PEERING_CONNECTION") return "Remote Peering";
      if (p === "LOOPBACK") return "Loopback";
      return prov || "-";
    }

    function drgDefaultRoleSummary(defaultFor) {
      const list = (defaultFor || []).map(t => {
        const u = String(t || "").toUpperCase();
        if (u === "VCN") return "VCN";
        if (u === "IPSEC_TUNNEL") return "IPSec";
        if (u === "VIRTUAL_CIRCUIT") return "Virtual Circuit";
        if (u === "REMOTE_PEERING_CONNECTION") return "RPC";
        return t;
      });
      return list.length ? `Default (${list.join(" / ")})` : "";
    }

    function drgPlural(count, singular, plural) {
      return `${count} ${count === 1 ? singular : plural}`;
    }

    function renderDrgCard(drg) {
      const isOpen = expandedDrgItems.has(drg.id);
      const rawSub = drgInnerTab[drg.id] || "attachments";
      const activeSub = rawSub === "attachments" ? "attachments" : "routing";
      const subF = drgSubFilter[drg.id] || { att: "VCN" };
      const atts = drg.attachments || [];
      const rts = drg.route_tables || [];
      const dists = drg.route_distributions || [];
      const impDists = dists.filter(d => String(d.distribution_type || "").toUpperCase() === "IMPORT");
      const expDists = dists.filter(d => String(d.distribution_type || "").toUpperCase() === "EXPORT");
      const totalRules = rts.reduce((acc, r) => acc + ((r.route_rules || []).length), 0);

      const chipBtn = (active, label, onclickExpr, activeBorder = "#2563eb") => `
        <button type="button" onclick="${onclickExpr}"
          style="padding:4px 10px;border-radius:999px;font-size:13.8px;cursor:pointer;border:1px solid ${active ? activeBorder : "var(--border-color)"};background:${active ? "var(--bg-card-tint)" : "var(--bg-surface)"};color:${active ? "var(--text-primary)" : "var(--text-muted)"};">
          ${label}
        </button>`;

      const renderDistCard = dist => {
        const dType = String(dist.distribution_type || "IMPORT").toUpperCase();
        const stmts = dist.statements || [];
        const usedRts = dist.used_by_route_tables || [];
        const usedAtts = dist.used_by_attachments || [];
        const usedLabel = dType === "IMPORT"
          ? (usedRts.length ? `Route Tables: ${usedRts.join(", ")}` : "Unassigned")
          : (usedAtts.length ? `Attachments: ${usedAtts.join(", ")}` : (dist.is_default_export ? "Default DRG Export" : "Unassigned"));

        const stmtRows = stmts.map(st => {
          const mcList = st.match_criteria || [];
          const mcText = mcList.length === 0
            ? "Match All Attachments"
            : mcList.map(mc => {
                if (mc.match_type === "MATCH_ALL") return "Match All Attachments";
                if (mc.match_type === "DRG_ATTACHMENT_TYPE") return `Attachment Type: ${drgAttachmentTypeMeta(mc.attachment_type).label}`;
                if (mc.match_type === "DRG_ATTACHMENT_ID") return `Attachment: ${mc.drg_attachment_name || "-"}`;
                return mc.match_type || "-";
              }).join(" · ");
          return `
            <tr>
              <td>${st.priority !== null && st.priority !== undefined ? st.priority : "-"}</td>
              <td><span class="status-pill status-enabled">${escapeHtml(st.action || "ACCEPT")}</span></td>
              <td>${escapeHtml(mcText)}</td>
            </tr>
          `;
        }).join("");
        const distOpen = expandedDrgDistItems.has(dist.id);
        return `
          <div class="drg-acc ${distOpen ? "expanded" : ""}" style="border:1px solid var(--border-color);border-radius:8px;overflow:hidden;background:var(--bg-surface);">
            <button type="button" class="drg-acc-head" onclick="toggleDrgDistCard('${escapeAttr(dist.id)}', this)"
              style="width:100%;text-align:left;border:none;display:flex;align-items:center;justify-content:space-between;gap:8px;padding:9px 12px;background:var(--bg-subtle);flex-wrap:wrap;cursor:pointer;">
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                ${chevronSvg()}
                <span style="font-size:15.5px;color:var(--text-primary);">${escapeHtml(dist.display_name)}</span>
                <span class="color-pill ${dist.is_autogenerated ? "pill-gw" : "pill-neutral"}">${dist.is_default_export ? "Default Export" : (dist.is_autogenerated ? "Autogenerated" : "Custom")}</span>
              </div>
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                <span class="color-pill pill-neutral">${escapeHtml(usedLabel)}</span>
                <span class="color-pill pill-rt">${drgPlural(stmts.length, "Statement", "Statements")}</span>
                ${statePillHtml(dist.lifecycle_state)}
              </div>
            </button>
            <div class="drg-acc-body">
              <div class="drg-acc-inner">
                <div style="padding:8px 10px;border-top:1px solid var(--border-color);">
                  ${stmts.length ? `
                    <div class="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Priority</th>
                            <th>Action</th>
                            <th>Match Criteria</th>
                          </tr>
                        </thead>
                        <tbody>${stmtRows}</tbody>
                      </table>
                    </div>
                  ` : `<div style="font-size:14.4px;color:var(--text-muted);padding:4px 2px;">No statements in this distribution.</div>`}
                </div>
              </div>
            </div>
          </div>
        `;
      };

      const renderRoutingSection = (secKey, title, count, pillCls, innerHtml) => {
        const secOpen = expandedDrgRoutingSections.has(`${drg.id}::${secKey}`);
        return `
          <div class="drg-acc ${secOpen ? "expanded" : ""}" style="border:1px solid var(--border-color);border-radius:9px;overflow:hidden;background:var(--bg-surface);">
            <button type="button" class="drg-acc-head" onclick="toggleDrgRoutingSection('${escapeAttr(drg.id)}', '${secKey}', this)"
              style="width:100%;text-align:left;border:none;display:flex;align-items:center;justify-content:space-between;gap:8px;padding:10px 14px;background:var(--bg-subtle);cursor:pointer;">
              <div style="display:flex;align-items:center;gap:8px;">
                ${chevronSvg()}
                <span style="font-size:16.1px;color:var(--text-primary);">${escapeHtml(title)}</span>
              </div>
              <span class="color-pill ${pillCls}">${count}</span>
            </button>
            <div class="drg-acc-body">
              <div class="drg-acc-inner">
                <div style="padding:10px 12px;display:flex;flex-direction:column;gap:8px;border-top:1px solid var(--border-color);">${innerHtml}</div>
              </div>
            </div>
          </div>
        `;
      };

      let subBodyHtml = "";
      if (activeSub === "attachments") {
        const typeOrder = ["VCN", "VIRTUAL_CIRCUIT", "IPSEC_TUNNEL", "REMOTE_PEERING_CONNECTION", "LOOPBACK"];
        const countsByType = {};
        typeOrder.forEach(k => { countsByType[k] = 0; });
        let crossTenancyCnt = 0;
        atts.forEach(a => {
          const k = drgAttachmentTypeMeta(a.network_type).key;
          countsByType[k] = (countsByType[k] || 0) + 1;
          if (a.is_cross_tenancy) crossTenancyCnt++;
        });

        const attFilterBar = `
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:8px;">
            ${typeOrder.map(tk => {
              const meta = drgAttachmentTypeMeta(tk);
              return chipBtn(subF.att === tk, `${escapeHtml(meta.label)} (${countsByType[tk] || 0})`, `setDrgSubFilter('${escapeAttr(drg.id)}', 'att', '${tk}')`);
            }).join("")}
            ${chipBtn(subF.att === "CROSS_TENANCY", `Cross-Tenancy (${crossTenancyCnt})`, `setDrgSubFilter('${escapeAttr(drg.id)}', 'att', 'CROSS_TENANCY')`)}
          </div>
        `;

        const shownAtts = subF.att === "CROSS_TENANCY"
          ? atts.filter(a => !!a.is_cross_tenancy)
          : atts.filter(a => drgAttachmentTypeMeta(a.network_type).key === subF.att);
        const rows = shownAtts.map(a => {
          const tMeta = drgAttachmentTypeMeta(a.network_type);
          const resourcePills = [];
          const routeModePills = [];
          if (tMeta.key === "VCN") {
            if (a.vcn_route_type) {
              const isSub = a.vcn_route_type === "SUBNET_CIDRS";
              routeModePills.push(`<span class="color-pill ${isSub ? "pill-subnet" : "pill-vcn"}" style="font-size:13.2px;padding:2px 8px;">${isSub ? "Subnet CIDRs" : "VCN CIDRs"}</span>`);
            }
            if (a.route_table_name) {
              routeModePills.push(`<span class="color-pill pill-rt" style="font-size:13.2px;padding:2px 8px;">Ingress RT: ${escapeHtml(a.route_table_name)}</span>`);
            }
          } else if (tMeta.key === "IPSEC_TUNNEL") {
            if (a.ipsec_connection_name) resourcePills.push(`<span class="color-pill pill-nsg" style="font-size:13.2px;padding:2px 8px;">IPSec: ${escapeHtml(a.ipsec_connection_name)}</span>`);
            if (a.transport_attachment_name) resourcePills.push(`<span class="color-pill pill-gw" style="font-size:13.2px;padding:2px 8px;">Over: ${escapeHtml(a.transport_attachment_name)}</span>`);
          } else if (tMeta.key === "VIRTUAL_CIRCUIT") {
            if (a.bandwidth_shape_name) resourcePills.push(`<span class="color-pill pill-comp" style="font-size:13.2px;padding:2px 8px;">${escapeHtml(a.bandwidth_shape_name)}</span>`);
            if (a.transport_only_mode) routeModePills.push(`<span class="color-pill pill-sec" style="font-size:13.2px;padding:2px 8px;">Transport-Only</span>`);
          } else if (tMeta.key === "REMOTE_PEERING_CONNECTION") {
            if (a.peering_status) resourcePills.push(`<span class="status-pill ${String(a.peering_status).toUpperCase() === "PEERED" ? "status-enabled" : "status-warning"}" style="font-size:13.2px;padding:2px 8px;">${escapeHtml(a.peering_status)}</span>`);
            if (a.peer_region_name) resourcePills.push(`<span class="color-pill pill-gw" style="font-size:13.2px;padding:2px 8px;">${escapeHtml(a.peer_region_name)}</span>`);
          } else if (tMeta.key === "LOOPBACK") {
            if ((a.loopback_names || []).length) resourcePills.push(`<span class="color-pill pill-sec" style="font-size:13.2px;padding:2px 8px;">Transports: ${escapeHtml(a.loopback_names.join(", "))}</span>`);
          }
          const resDisplay = (a.network_name && !String(a.network_name).startsWith("ocid1."))
            ? a.network_name
            : (a.ipsec_connection_name || a.display_name || "-");
          const drgRtDisplay = a.drg_route_table_name || "Default Route Table";
          const expDisplay = tMeta.key === "VCN"
            ? "-"
            : (a.export_drg_route_distribution_name || "Default Export");
          const expPillCls = tMeta.key === "VCN"
            ? ""
            : (a.export_drg_route_distribution_name ? "pill-sec" : "pill-neutral");
          return `
            <tr>
              <td>
                <div style="color:var(--text-primary);">${escapeHtml(a.display_name || "-")}</div>
                ${a.is_cross_tenancy ? `<span class="color-pill pill-gw" style="margin-top:3px;font-size:12.7px;padding:1px 7px;">Cross-Tenancy</span>` : ""}
              </td>
              <td><span class="color-pill ${tMeta.pill}">${escapeHtml(tMeta.label)}</span></td>
              <td>
                <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                  <span class="color-pill ${tMeta.pill}">${escapeHtml(resDisplay)}</span>
                  ${resourcePills.join("")}
                </div>
              </td>
              <td>
                ${routeModePills.length
                  ? `<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">${routeModePills.join("")}</div>`
                  : `<span style="color:var(--text-muted);">-</span>`}
              </td>
              <td><span class="color-pill pill-rt">${escapeHtml(drgRtDisplay)}</span></td>
              <td>${expPillCls ? `<span class="color-pill ${expPillCls}">${escapeHtml(expDisplay)}</span>` : `<span style="color:var(--text-muted);">-</span>`}</td>
              <td>${statePillHtml(a.lifecycle_state)}</td>
            </tr>
          `;
        }).join("");

        const emptyFilterLbl = subF.att === "ALL"
          ? ""
          : (subF.att === "CROSS_TENANCY" ? "Cross-Tenancy " : `${escapeHtml(drgAttachmentTypeMeta(subF.att).label)} `);
        subBodyHtml = attFilterBar + (shownAtts.length ? `
          <div class="table-wrap" style="border:1px solid var(--border-color);border-radius:8px;">
            <table>
              <thead>
                <tr>
                  <th>Attachment Name</th>
                  <th>Attachment Type</th>
                  <th>Attached Resource</th>
                  <th>Route Mode &amp; Ingress RT</th>
                  <th>DRG Route Table</th>
                  <th>Export Route Distribution</th>
                  <th>State</th>
                </tr>
              </thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        ` : `<div class="empty-state" style="padding:16px;">No ${emptyFilterLbl}attachments on this DRG.</div>`);
      } else {
        const rtListHtml = rts.length ? rts.map(rt => {
          const rules = rt.route_rules || [];
          const staticCnt = rules.filter(x => String(x.route_type || "").toUpperCase() === "STATIC").length;
          const dynCnt = rules.length - staticCnt;
          const rtOpen = expandedDrgRouteTables.has(rt.id);
          const roleText = drgDefaultRoleSummary(rt.is_default_for);
          const assignedAtts = rt.assigned_attachments || [];
          const ruleRows = rules.map(rr => {
            let flagHtml = `<span class="status-pill status-enabled">Active</span>`;
            if (rr.is_blackhole) flagHtml = `<span class="status-pill status-error">Blackhole</span>`;
            else if (rr.is_conflict) flagHtml = `<span class="status-pill status-warning">Conflict</span>`;
            return `
              <tr>
                <td><span class="color-pill pill-rt">${escapeHtml(rr.destination || "-")}</span></td>
                <td>${escapeHtml(rr.destination_type === "CIDR_BLOCK" ? "CIDR Block" : (rr.destination_type || "CIDR Block"))}</td>
                <td><span class="color-pill ${String(rr.route_type || "").toUpperCase() === "STATIC" ? "pill-sec" : "pill-subnet"}">${escapeHtml(rr.route_type || "-")}</span></td>
                <td><span class="color-pill pill-neutral">${escapeHtml(drgProvenanceLabel(rr.route_provenance))}</span></td>
                <td><span class="color-pill pill-vcn">${escapeHtml(rr.next_hop_attachment_name || "-")}</span></td>
                <td>${flagHtml}</td>
              </tr>
            `;
          }).join("");
          return `
            <div class="drg-acc ${rtOpen ? "expanded" : ""}" style="border:1px solid var(--border-color);border-radius:8px;overflow:hidden;background:var(--bg-surface);">
              <button type="button" class="drg-acc-head" onclick="toggleDrgRtRules('${escapeAttr(rt.id)}', this)"
                style="width:100%;text-align:left;border:none;display:flex;align-items:center;justify-content:space-between;gap:8px;padding:9px 12px;background:var(--bg-subtle);flex-wrap:wrap;cursor:pointer;">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                  ${chevronSvg()}
                  <span style="font-size:15.5px;color:var(--text-primary);">${escapeHtml(rt.display_name)}</span>
                  ${roleText ? `<span class="color-pill pill-vcn">${escapeHtml(roleText)}</span>` : `<span class="color-pill pill-neutral">Custom</span>`}
                </div>
                <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                  <span class="color-pill pill-neutral">ECMP: ${rt.is_ecmp_enabled ? "On" : "Off"}</span>
                  <span class="color-pill pill-rt">${drgPlural(rules.length, "Rule", "Rules")}${rules.length ? ` (${dynCnt} Dyn · ${staticCnt} Static)` : ""}</span>
                  ${statePillHtml(rt.lifecycle_state)}
                </div>
              </button>
              <div class="drg-acc-body">
                <div class="drg-acc-inner">
                  <div style="padding:10px 12px;display:flex;flex-direction:column;gap:8px;border-top:1px solid var(--border-color);">
                    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;font-size:14.4px;color:var(--text-muted);padding:6px 10px;background:var(--bg-subtle);border-radius:6px;">
                      <div>Import Distribution: <span style="color:var(--text-primary);">${escapeHtml(rt.import_drg_route_distribution_name || "None (Static Only)")}</span></div>
                      <div>Assigned Attachments: <span style="color:var(--text-primary);">${assignedAtts.length ? escapeHtml(assignedAtts.join(", ")) : "None"}</span></div>
                    </div>
                    ${rules.length ? `
                      <div class="table-wrap">
                        <table>
                          <thead>
                            <tr>
                              <th>Destination</th>
                              <th>Destination Type</th>
                              <th>Route Type</th>
                              <th>Origin</th>
                              <th>Next Hop Attachment</th>
                              <th>Status</th>
                            </tr>
                          </thead>
                          <tbody>${ruleRows}</tbody>
                        </table>
                      </div>
                    ` : `<div style="font-size:14.4px;color:var(--text-muted);padding:4px 2px;">No route rules in this route table.</div>`}
                  </div>
                </div>
              </div>
            </div>
          `;
        }).join("") : `<div style="font-size:14.4px;color:var(--text-muted);padding:4px 2px;">No DRG Route Tables configured.</div>`;

        const impListHtml = impDists.length
          ? impDists.map(renderDistCard).join("")
          : `<div style="font-size:14.4px;color:var(--text-muted);padding:4px 2px;">No Import Route Distributions configured.</div>`;

        const expListHtml = expDists.length
          ? expDists.map(renderDistCard).join("")
          : `<div style="font-size:14.4px;color:var(--text-muted);padding:4px 2px;">No Export Route Distributions configured.</div>`;

        subBodyHtml = `<div style="display:flex;flex-direction:column;gap:8px;">
          ${renderRoutingSection("route_tables", "DRG Route Tables", rts.length, "pill-rt", rtListHtml)}
          ${renderRoutingSection("import_dists", "Import Route Distributions", impDists.length, "pill-vcn", impListHtml)}
          ${renderRoutingSection("export_dists", "Export Route Distributions", expDists.length, "pill-sec", expListHtml)}
        </div>`;
      }

      return `
        <div class="vcn-group-card drg-acc ${isOpen ? "expanded" : ""}">
          <button type="button" class="vcn-group-header drg-acc-head" onclick="toggleDrgItem('${escapeAttr(drg.id)}', this)">
            <div class="vcn-group-left">
              ${chevronSvg()}
              ${ociMonDotHtml(drg.id, drg.display_name, "DRG")}
              <span class="icon-badge icon-gw"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="3"/><path d="M8 12h8M12 8v8"/></svg></span>
              <span class="vcn-group-title">${escapeHtml(drg.display_name)}</span>
              ${drg.tenancy_name ? `<span class="color-pill pill-neutral">${escapeHtml(drg.tenancy_name)}</span>` : ""}
              <span class="color-pill pill-comp">${escapeHtml(drg.compartment_name || "-")}</span>
              <span class="color-pill pill-vcn">${escapeHtml(drg.region || "-")}</span>
              ${drg.redundancy_status ? `<span class="color-pill pill-neutral">${escapeHtml(String(drg.redundancy_status).replace(/_/g, " "))}</span>` : ""}
            </div>
            <div class="vcn-group-right">
              <span class="color-pill pill-subnet">${drgPlural(atts.length, "Attachment", "Attachments")}</span>
              <span class="color-pill pill-rt">${drgPlural(rts.length, "Route Table", "Route Tables")}</span>
              <span class="color-pill pill-sec">${drgPlural(dists.length, "Distribution", "Distributions")}</span>
              <span class="color-pill pill-neutral">${drgPlural(totalRules, "Rule", "Rules")}</span>
              ${statePillHtml(drg.lifecycle_state)}
            </div>
          </button>
          <div class="vcn-group-body drg-acc-body">
            <div class="drg-acc-inner">
              <div class="drg-acc-pad">
                <div class="inner-tabs" style="margin-bottom:10px;">
                  <button type="button" class="inner-tab ${activeSub === "attachments" ? "active" : ""}" onclick="setDrgInnerTab('${escapeAttr(drg.id)}', 'attachments')">Attachments (${atts.length})</button>
                  <button type="button" class="inner-tab ${activeSub === "routing" ? "active" : ""}" onclick="setDrgInnerTab('${escapeAttr(drg.id)}', 'routing')">Routing (${rts.length + dists.length})</button>
                </div>
                ${subBodyHtml}
              </div>
            </div>
          </div>
        </div>
      `;
    }

    function filterIpsecList(items) {
      const q = ccSearchFilter.trim().toLowerCase();
      return (items || []).filter(item => {
        if (ccTenancyFilter !== "ALL" && item.tenancy_id !== ccTenancyFilter) return false;
        if (ccRegionFilter !== "ALL" && item.region !== ccRegionFilter) return false;
        if (ccCompartmentFilter !== "ALL" && item.compartment_name !== ccCompartmentFilter) return false;
        if (ccStateFilter !== "ALL" && item.lifecycle_state !== ccStateFilter) return false;
        if (!q) return true;
        const cpeTxt = `${item.cpe?.display_name || ""} ${item.cpe?.ip_address || ""} ${item.cpe?.cpe_device_shape_name || ""}`;
        const drgTxt = `${item.drg?.display_name || ""} ${(item.drg_attachments || []).map(a => `${a.display_name} ${a.network_name}`).join(" ")}`;
        const tunTxt = (item.tunnels || []).map(t => `${t.display_name} ${t.vpn_ip} ${t.cpe_ip} ${t.routing}`).join(" ");
        const rtTxt = (item.static_routes || []).join(" ");
        return [item.display_name, item.compartment_name, item.region, item.transport_type, cpeTxt, drgTxt, tunTxt, rtTxt]
          .join(" ").toLowerCase().includes(q);
      });
    }

    function ccTunnelStatusPill(status) {
      const u = String(status || "UNKNOWN").toUpperCase();
      const cls = u === "UP" ? "status-enabled" : (u === "PARTIAL_UP" || u === "DOWN_FOR_MAINTENANCE" ? "status-warning" : "status-error");
      return `<span class="status-pill ${cls}">${escapeHtml(u)}</span>`;
    }

    function ccRoutingTypeLabel(routing) {
      const r = String(routing || "").toUpperCase();
      if (r === "BGP") return "Dynamic (BGP)";
      if (r === "STATIC") return "Static";
      if (r === "POLICY") return "Policy-Based";
      return routing || "-";
    }

    function renderIpsecCard(ipsc) {
      const isOpen = expandedIpsecItems.has(ipsc.id);
      const cpe = ipsc.cpe || {};
      const drg = ipsc.drg || {};
      const atts = ipsc.drg_attachments || [];
      const tunnels = ipsc.tunnels || [];
      const staticRoutes = ipsc.static_routes || [];
      const upCount = tunnels.filter(t => String(t.status || "").toUpperCase() === "UP").length;
      const totalRoutesCount = staticRoutes.length + tunnels.reduce((acc, t) => acc + (t.routes || []).length, 0);
      const routingTypes = Array.from(new Set(tunnels.map(t => ccRoutingTypeLabel(t.routing)).filter(v => v && v !== "-")));
      const tunStatusBadge = (tun, idx) => {
        if (!tun) return `<span class="color-pill pill-neutral">Tunnel-${idx}: -</span>`;
        const st = String(tun.status || "DOWN").toUpperCase();
        const cls = st === "UP" ? "status-enabled" : (st === "PARTIAL_UP" || st === "DOWN_FOR_MAINTENANCE" ? "status-warning" : "status-error");
        return `<span class="status-pill ${cls}">Tunnel-${idx}: ${escapeHtml(st)}</span>`;
      };
      const t1 = tunnels[0] || null;
      const t2 = tunnels[1] || null;
      const extraTunnels = tunnels.slice(2).map((t, idx) => tunStatusBadge(t, idx + 3)).join(" ");

      const kvRow = (label, val) => `
        <div class="line-kv-row">
          <span class="line-kv-label">${label}</span>
          <span class="line-kv-val">${val}</span>
        </div>
      `;

      const tunnelTableRows = tunnels.length === 0
        ? `<tr><td colspan="10">No tunnels returned for this IPsec connection.</td></tr>`
        : tunnels.map((tun, idx) => {
            const tKey = `${ipsc.id}::${tun.id}`;
            const tOpen = expandedIpsecTunnels.has(tKey);
            const p1 = tun.phase_one || {};
            const p2 = tun.phase_two || {};
            const bgp = tun.bgp || {};
            const enc = tun.encryption_domain || {};
            const tRoutes = tun.routes || [];
            const routeRows = [];

            tRoutes.forEach(r => {
              routeRows.push(`
                <tr>
                  <td><span class="color-pill pill-vcn">${escapeHtml(r.prefix || "-")}</span></td>
                  <td><span class="color-pill ${r.advertiser === "ORACLE" ? "pill-subnet" : "pill-rt"}">${escapeHtml(r.advertiser || "BGP")}</span></td>
                  <td>${(r.as_path || []).length ? escapeHtml(r.as_path.join(" -> ")) : "-"}</td>
                  <td>${r.is_best_path === null || r.is_best_path === undefined ? "-" : (r.is_best_path ? `<span class="status-pill status-enabled">Yes</span>` : "No")}</td>
                  <td>${r.age ? escapeHtml(String(r.age)) : "-"}</td>
                </tr>
              `);
            });
            staticRoutes.forEach(cidr => {
              routeRows.push(`
                <tr>
                  <td><span class="color-pill pill-sec">${escapeHtml(cidr)}</span></td>
                  <td><span class="color-pill pill-neutral">STATIC_ROUTE</span></td>
                  <td>-</td>
                  <td><span class="status-pill status-enabled">Configured</span></td>
                  <td>Static</td>
                </tr>
              `);
            });

            const p1Badge = p1.is_ike_established === null || p1.is_ike_established === undefined
              ? "-"
              : (p1.is_ike_established ? `<span class="status-pill status-enabled">UP</span>` : `<span class="status-pill status-error">DOWN</span>`);
            const p2Badge = p2.is_esp_established === null || p2.is_esp_established === undefined
              ? "-"
              : (p2.is_esp_established ? `<span class="status-pill status-enabled">UP</span>` : `<span class="status-pill status-error">DOWN</span>`);

            const tunAtts = atts.filter(a => a.network_id === tun.id);
            const attRowsHtml = tunAtts.length
              ? tunAtts.map(a => `
                  <tr>
                    <td><span class="color-pill pill-sec">${escapeHtml(a.display_name || "-")}</span></td>
                    <td><span class="color-pill pill-vcn">${escapeHtml(drg.display_name || "-")}</span> ${drg.lifecycle_state ? statePillHtml(drg.lifecycle_state) : ""}</td>
                    <td>${escapeHtml(a.network_type || "IPSEC_TUNNEL")}</td>
                    <td><span class="color-pill pill-subnet">${escapeHtml(a.network_name || "-")}</span></td>
                    <td>${statePillHtml(a.lifecycle_state)}</td>
                  </tr>
                `).join("")
              : `<tr><td colspan="5">DRG <span class="color-pill pill-vcn">${escapeHtml(drg.display_name || "-")}</span> — No DRG attachment linked to this tunnel</td></tr>`;

            const curTunTab = (window.ipsecTunnelInnerTab || {})[tKey] || "overview";

            const p1StateHtml = p1.is_ike_established === null || p1.is_ike_established === undefined
              ? `<span class="color-pill pill-neutral">Pending</span>`
              : (p1.is_ike_established ? `<span class="status-pill status-enabled">Established</span>` : `<span class="status-pill status-error">Not Established</span>`);
            const p2StateHtml = p2.is_esp_established === null || p2.is_esp_established === undefined
              ? `<span class="color-pill pill-neutral">Pending</span>`
              : (p2.is_esp_established ? `<span class="status-pill status-enabled">Established</span>` : `<span class="status-pill status-error">Not Established</span>`);

            return `
              <tr style="cursor:pointer;${tOpen ? "background:var(--bg-card-tint);" : ""}" onclick="toggleIpsecTunnel('${escapeAttr(tKey)}')">
                <td>
                  <div style="display:flex;align-items:center;gap:8px;">
                    <svg class="chevron-icon" style="${tOpen ? "transform:rotate(90deg);color:var(--vcn-accent);" : ""}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 6 15 12 9 18"/></svg>
                    ${ociMonDotHtml(tun.id, `${ipsc.display_name || ""} / ${tun.display_name || "Tunnel"}`, "IPSec Tunnel")}
                    <span>Tunnel-${idx + 1}: ${escapeHtml(tun.display_name || "Tunnel")}</span>
                  </div>
                </td>
                <td>${ccTunnelStatusPill(tun.status)}</td>
                <td><span class="color-pill pill-vcn">${escapeHtml(tun.vpn_ip || "-")}</span></td>
                <td><span class="color-pill pill-sec">${escapeHtml(tun.cpe_ip || cpe.ip_address || "-")}</span></td>
                <td><span class="color-pill pill-rt">${escapeHtml(ccRoutingTypeLabel(tun.routing))}</span></td>
                <td>${escapeHtml(tun.ike_version || "-")}</td>
                <td>${p1Badge}</td>
                <td>${p2Badge}</td>
                <td><span class="color-pill pill-neutral">${routeRows.length} Route(s)</span></td>
                <td>${statePillHtml(tun.lifecycle_state)}</td>
              </tr>
              ${tOpen ? `
                <tr>
                  <td colspan="10" style="padding:12px 14px;background:var(--bg-card-tint);border-left:4px solid ${String(tun.status || "").toUpperCase() === "UP" ? "#16a34a" : "#dc2626"};">
                    <div class="inner-tabs" style="margin-bottom:10px;">
                      <button type="button" class="inner-tab ${curTunTab === "overview" ? "active" : ""}" onclick="event.stopPropagation(); window.ipsecTunnelInnerTab=window.ipsecTunnelInnerTab||{}; window.ipsecTunnelInnerTab['${escapeAttr(tKey)}']='overview'; renderCcBodyOnly(false);">Overview &amp; Parameters</button>
                      <button type="button" class="inner-tab ${curTunTab === "routes" ? "active" : ""}" onclick="event.stopPropagation(); window.ipsecTunnelInnerTab=window.ipsecTunnelInnerTab||{}; window.ipsecTunnelInnerTab['${escapeAttr(tKey)}']='routes'; renderCcBodyOnly(false);">Routes (${routeRows.length})</button>
                      <button type="button" class="inner-tab ${curTunTab === "metrics" ? "active" : ""}" onclick="event.stopPropagation(); window.ipsecTunnelInnerTab=window.ipsecTunnelInnerTab||{}; window.ipsecTunnelInnerTab['${escapeAttr(tKey)}']='metrics'; renderCcBodyOnly(false);">Metrics</button>
                    </div>
                    ${curTunTab === "metrics" ? renderOciMetricsTabHtml("ipsec_tunnel", tun.id, "oci_vpn") : (curTunTab === "routes" ? `
                      <div class="line-section inst-card-place">
                        <div class="line-section-head">
                          <span style="color:var(--comp-accent);">Routes (Static &amp; BGP Learned / Advertised)</span>
                          <span class="color-pill pill-comp">${routeRows.length} Route(s)</span>
                        </div>
                        <div class="table-wrap">
                          <table>
                            <thead><tr><th>Prefix / CIDR</th><th>Advertiser / Source</th><th>AS Path</th><th>Status / Best Path</th><th>Age / Mode</th></tr></thead>
                            <tbody>${routeRows.length ? routeRows.join("") : `<tr><td colspan="5">No learned BGP or static routes reported on this tunnel.</td></tr>`}</tbody>
                          </table>
                        </div>
                      </div>
                    ` : `<div class="line-stack">
                      <div class="line-section inst-card-vol">
                        <div class="line-section-head">
                          <span style="color:var(--sec-accent);">CPE, DRG &amp; Attachment Details</span>
                          <span class="color-pill pill-rt">CPE: ${escapeHtml(cpe.display_name || "-")} (${escapeHtml(cpe.ip_address || "-")}) · ${escapeHtml(cpe.cpe_device_shape_name || "-")}</span>
                        </div>
                        <div class="table-wrap">
                          <table>
                            <thead><tr><th>Attachment Name</th><th>DRG Gateway</th><th>Network Type</th><th>Attached Network</th><th>Attachment State</th></tr></thead>
                            <tbody>${attRowsHtml}</tbody>
                          </table>
                        </div>
                      </div>

                      <div class="line-section inst-card-net">
                        <div class="line-section-head">
                          <span style="color:var(--vcn-accent);">Tunnel-${idx + 1} Cryptographic Parameters (IKE Phase 1 &amp; IPsec Phase 2)</span>
                          <span class="color-pill pill-rt">${escapeHtml(ccRoutingTypeLabel(tun.routing))}</span>
                        </div>
                        <div class="table-wrap">
                          <table>
                            <thead>
                              <tr>
                                <th>Phase</th>
                                <th>Protocol</th>
                                <th>Negotiation Status</th>
                                <th>Encryption</th>
                                <th>Authentication</th>
                                <th>DH Group / PFS</th>
                                <th>Lifetime</th>
                                <th>Remaining</th>
                                <th>Config Mode</th>
                              </tr>
                            </thead>
                            <tbody>
                              <tr>
                                <td>IKE Phase 1</td>
                                <td><span class="color-pill pill-subnet">IKE ${escapeHtml(tun.ike_version || "-")}</span></td>
                                <td>${p1StateHtml}</td>
                                <td>${escapeHtml(p1.encryption && p1.encryption !== "-" ? p1.encryption : "Oracle Default")}</td>
                                <td>${escapeHtml(p1.authentication && p1.authentication !== "-" ? p1.authentication : "Oracle Default")}</td>
                                <td>${escapeHtml(p1.dh_group && p1.dh_group !== "-" ? p1.dh_group : "Oracle Default")}</td>
                                <td>${p1.lifetime != null ? `${p1.lifetime} s` : "-"}</td>
                                <td>${p1.remaining_lifetime != null ? `${p1.remaining_lifetime} s` : "-"}</td>
                                <td>${p1.is_custom ? "Custom" : "Oracle Default"}</td>
                              </tr>
                              <tr>
                                <td>IPsec Phase 2</td>
                                <td><span class="color-pill pill-sec">ESP</span></td>
                                <td>${p2StateHtml}</td>
                                <td>${escapeHtml(p2.encryption && p2.encryption !== "-" ? p2.encryption : "Oracle Default")}</td>
                                <td>${escapeHtml(p2.authentication && p2.authentication !== "-" ? p2.authentication : "Oracle Default")}</td>
                                <td>${p2.is_pfs_enabled ? `PFS (${escapeHtml(p2.dh_group && p2.dh_group !== "-" ? p2.dh_group : "Enabled")})` : "PFS Disabled"}</td>
                                <td>${p2.lifetime != null ? `${p2.lifetime} s` : "-"}</td>
                                <td>${p2.remaining_lifetime != null ? `${p2.remaining_lifetime} s` : "-"}</td>
                                <td>${p2.is_custom ? "Custom" : "Oracle Default"}</td>
                              </tr>
                            </tbody>
                          </table>
                        </div>
                      </div>

                      <div class="line-section inst-card-image">
                        <div class="line-section-head">
                          <span style="color:var(--subnet-accent);">Session, Peer, DPD &amp; NAT-T Parameters</span>
                        </div>
                        <div class="table-wrap">
                          <table>
                            <thead>
                              <tr>
                                <th>Oracle Peer IP</th>
                                <th>Customer CPE IP</th>
                                <th>Tunnel Type</th>
                                <th>DPD Mode</th>
                                <th>DPD Timeout</th>
                                <th>NAT Translation</th>
                                <th>Oracle Initiate Mode</th>
                                <th>Transport</th>
                              </tr>
                            </thead>
                            <tbody>
                              <tr>
                                <td><span class="color-pill pill-vcn">${escapeHtml(tun.vpn_ip || "-")}</span></td>
                                <td><span class="color-pill pill-sec">${escapeHtml(tun.cpe_ip || cpe.ip_address || "-")}</span></td>
                                <td><span class="color-pill pill-rt">${escapeHtml(ccRoutingTypeLabel(tun.routing))}</span></td>
                                <td>${escapeHtml(tun.dpd_mode || "-")}</td>
                                <td>${tun.dpd_timeout_in_sec != null ? `${tun.dpd_timeout_in_sec} s` : "-"}</td>
                                <td>${escapeHtml(tun.nat_translation_enabled || "-")}</td>
                                <td>${escapeHtml(tun.oracle_can_initiate || "-")}</td>
                                <td>${escapeHtml(ipsc.transport_type || "INTERNET")}</td>
                              </tr>
                            </tbody>
                          </table>
                        </div>
                      </div>

                      ${(String(tun.routing || "").toUpperCase() === "BGP" || bgp.bgp_state || bgp.oracle_bgp_asn) ? `
                        <div class="line-section inst-card-compute">
                          <div class="line-section-head"><span style="color:var(--rt-accent);">BGP Peering Session</span></div>
                          <div class="table-wrap">
                            <table>
                              <thead><tr><th>BGP State</th><th>IPv6 State</th><th>Oracle BGP ASN</th><th>Customer BGP ASN</th><th>Oracle Interface IP</th><th>Customer Interface IP</th></tr></thead>
                              <tbody>
                                <tr>
                                  <td>${bgp.bgp_state ? ccTunnelStatusPill(bgp.bgp_state) : "-"}</td>
                                  <td>${escapeHtml(bgp.bgp_ipv6_state || "-")}</td>
                                  <td>${bgp.oracle_bgp_asn ?? "-"}</td>
                                  <td>${bgp.customer_bgp_asn ?? "-"}</td>
                                  <td>${escapeHtml(bgp.oracle_interface_ip || "-")}</td>
                                  <td>${escapeHtml(bgp.customer_interface_ip || "-")}</td>
                                </tr>
                              </tbody>
                            </table>
                          </div>
                        </div>
                      ` : ""}

                      ${(enc.oracle_traffic_selector?.length || enc.cpe_traffic_selector?.length) ? `
                        <div class="line-section inst-card-compute">
                          <div class="line-section-head"><span style="color:var(--rt-accent);">Encryption Domain Traffic Selectors</span></div>
                          <div class="table-wrap">
                            <table>
                              <thead><tr><th>Oracle Traffic Selectors</th><th>CPE Traffic Selectors</th></tr></thead>
                              <tbody>
                                <tr>
                                  <td>${(enc.oracle_traffic_selector || []).map(c => `<span class="color-pill pill-vcn">${escapeHtml(c)}</span>`).join(" ") || "-"}</td>
                                  <td>${(enc.cpe_traffic_selector || []).map(c => `<span class="color-pill pill-sec">${escapeHtml(c)}</span>`).join(" ") || "-"}</td>
                                </tr>
                              </tbody>
                            </table>
                          </div>
                        </div>
                      ` : ""}

                    </div>`)}
                  </td>
                </tr>
              ` : ""}
            `;
          }).join("");

      return `
        <div class="vcn-group-card ${isOpen ? "expanded" : ""}" style="border-left:4px solid ${upCount === tunnels.length && tunnels.length > 0 ? "#16a34a" : (upCount > 0 ? "#d97706" : "var(--vcn-accent)")};">
          <button type="button" class="vcn-group-header" onclick="toggleIpsecItem('${escapeAttr(ipsc.id)}')">
            <div class="vcn-group-left">
              ${chevronSvg()}
              ${ociMonDotHtml(ipsc.id, ipsc.display_name, "IPSec")}
              <span class="icon-badge icon-vcn">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
              </span>
              <span class="vcn-group-title">${escapeHtml(ipsc.display_name)}</span>
              <span class="color-pill pill-vcn">CPE: ${escapeHtml(cpe.display_name || "-")}</span>
              <span class="color-pill pill-neutral">Created: ${escapeHtml(formatUtc(ipsc.time_created))}</span>
            </div>
            <div class="vcn-group-right">
              ${tunStatusBadge(t1, 1)}
              ${tunStatusBadge(t2, 2)}
              ${extraTunnels}
              <span class="color-pill pill-comp">Compartment: ${escapeHtml(ipsc.compartment_name)}</span>
              ${statePillHtml(ipsc.lifecycle_state)}
            </div>
          </button>
          <div class="vcn-group-body">
            <div class="table-wrap" style="border:1.5px solid var(--border-color);border-radius:8px;">
              <table>
                <thead>
                  <tr>
                    <th>Tunnel (Click row to expand Peer, Attachments, Parameters, Routes &amp; Metrics)</th>
                    <th>Status</th>
                    <th>Peer IP (Oracle)</th>
                    <th>CPE IP</th>
                    <th>Tunnel Type</th>
                    <th>IKE</th>
                    <th>Phase 1</th>
                    <th>Phase 2</th>
                    <th>Routes</th>
                    <th>Lifecycle</th>
                  </tr>
                </thead>
                <tbody>${tunnelTableRows}</tbody>
              </table>
            </div>
          </div>
        </div>
      `;
    }

    function renderCustomerConnectivityModule(container, stageClass) {
      const syncInfo = ccData.sync_info || {};
      const summary = ccData.summary || {};

      container.innerHTML = `
        <div class="${stageClass}" style="display:flex;flex-direction:column;flex:1;min-height:0;">
          ${apiError ? `<div class="alert-error"><span>${escapeHtml(apiError)}</span><button class="btn-secondary" onclick="syncCcNow()">Retry Sync</button></div>` : ""}
          <div class="sync-bar">
            <div class="sync-meta">
              <span class="sync-chip">
                <span class="dot-indicator" style="background-color:${syncInfo.last_error ? '#dc2626' : '#10b981'};"></span>
                Last Sync: ${escapeHtml(formatUtc(syncInfo.last_sync_at))}
              </span>
            </div>
            <div class="sync-controls" id="ccSyncControlsBar"></div>
          </div>
          <div class="net-tabs" id="ccTabsBar"></div>
          <div class="tab-toolbar" id="ccFilterToolbar"></div>
          <div id="ccTabBody" style="flex:1;display:flex;flex-direction:column;"></div>
        </div>
      `;

      renderCcControlsAndBody(false);
    }

    function renderCcControlsAndBody(animateBody) {
      const summary = ccData.summary || {};
      const controlsEl = document.getElementById("ccSyncControlsBar");
      if (controlsEl) {
        const tenancyOpts = [
          { value: "ALL", label: "All Tenancies", color: "#64748b" },
          ...ociTenancies.map(t => ({ value: t.id, label: t.tenancy_name || "Tenancy", color: "#c74634" }))
        ];
        const allItems = [
          ...(ccData.ipsec_connections || []),
          ...(ccData.drgs || []),
          ...(ccData.cpes || [])
        ];
        const allRegs = Array.from(new Set(allItems.map(x => x.region).filter(Boolean))).sort();
        const regionOpts = [
          { value: "ALL", label: "All Regions", color: "#64748b" },
          ...allRegs.map(r => ({ value: r, label: r, color: "#0ea5e9" }))
        ];
        const ccAllRegs = getOciTenancyRegions(ccTenancyFilter, [...(ccData.ipsec_connections || []), ...(ccData.drgs || []), ...(ccData.api_gateways || []), ...(ccData.virtual_circuits || [])]);
        const ccRegionOpts = [
          { value: "ALL", label: "All Regions", color: "#64748b" },
          ...ccAllRegs.map(r => ({ value: r, label: r, color: "#0ea5e9" }))
        ];

        controlsEl.innerHTML = `
          ${buildGraphicDropdown("ccTenancy", "cc_tenancy", ccTenancyFilter, tenancyOpts, "#c74634")}
          ${ccTenancyFilter !== "ALL" ? buildGraphicDropdown("ccRegion", "cc_region", ccRegionFilter, ccRegionOpts, "#0ea5e9") : ""}
          <input type="text" class="filter-input" id="ccSearchBox" placeholder="Search IPsec, DRG, attachment, route..." value="${escapeHtml(ccSearchFilter)}" oninput="ccSearchFilter=this.value; renderCcBodyOnly(false);" />
          <button type="button" class="btn-primary" onclick="syncCcNow()" ${isCcSyncing ? "disabled" : ""}>
            ${isCcSyncing ? "Syncing Connectivity..." : "Sync Connectivity"}
          </button>
        `;
      }

      const tabsEl = document.getElementById("ccTabsBar");
      if (tabsEl) {
        tabsEl.innerHTML = CUSTOMER_CONNECTIVITY_TABS.map(tab => `
          <button type="button" class="net-tab ${activeCcTab === tab.id ? "active" : ""}" data-tab="${tab.id}" onclick="setCcTab('${tab.id}')">
            ${tabIconSvg(tab.id)}
            <span>${escapeHtml(tab.label)}</span>
            ${tab.id === "ipsec"
              ? `<span class="tab-count">${summary.ipsec_connections || 0}</span>`
              : (tab.id === "drg"
                ? `<span class="tab-count">${summary.drgs ?? (ccData.drgs || []).length ?? 0}</span>`
                : (tab.id === "apis"
                  ? `<span class="tab-count">${summary.apis ?? (ccData.apis || []).length ?? 0}</span>`
                  : (tab.id === "gateways"
                    ? `<span class="tab-count">${summary.api_gateways ?? (ccData.api_gateways || []).length ?? 0}</span>`
                    : `<span class="tab-count">${summary.fastconnect ?? ((ccData.virtual_circuits || []).length + (ccData.cross_connect_groups || []).length + (ccData.cross_connects || []).length)}</span>`)))
            }
          </button>
        `).join("");
      }

      const toolbarEl = document.getElementById("ccFilterToolbar");
      if (toolbarEl) {
        const sourceList = activeCcTab === "drg"
          ? (ccData.drgs || [])
          : (activeCcTab === "apis"
            ? (ccData.apis || [])
            : (activeCcTab === "gateways"
              ? (ccData.api_gateways || [])
              : (activeCcTab === "fastconnect"
                ? [...(ccData.virtual_circuits || []), ...(ccData.cross_connect_groups || []), ...(ccData.cross_connects || [])]
                : (ccData.ipsec_connections || []))));
        const baseItems = sourceList.filter(item => {
          if (ccTenancyFilter !== "ALL" && item.tenancy_id && item.tenancy_id !== ccTenancyFilter) return false;
          if (ccRegionFilter !== "ALL" && item.region !== ccRegionFilter) return false;
          return true;
        });
        const comps = ["ALL", ...Array.from(new Set(baseItems.map(x => x.compartment_name).filter(Boolean))).sort()];
        const states = ["ALL", ...Array.from(new Set(baseItems.map(x => x.lifecycle_state).filter(Boolean))).sort()];
        const compOpts = comps.map(c => ({ value: c, label: c === "ALL" ? "All Compartments" : c, color: c === "ALL" ? "#64748b" : "#0ea5e9" }));
        const stateOpts = states.map(s => ({ value: s, label: s === "ALL" ? "All States" : s, color: s === "AVAILABLE" || s === "PROVISIONED" ? "#16a34a" : "#64748b" }));
        const expFn = activeCcTab === "drg" ? "expandAllDrg()" : (activeCcTab === "fastconnect" ? "expandAllFc()" : "expandAllIpsec()");
        const colFn = activeCcTab === "drg" ? "collapseAllDrg()" : (activeCcTab === "fastconnect" ? "collapseAllFc()" : "collapseAllIpsec()");
        toolbarEl.innerHTML = `
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            ${comps.length > 1 ? buildGraphicDropdown("ccComp", "cc_compartment", ccCompartmentFilter, compOpts, "var(--comp-accent)") : ""}
            ${states.length > 1 ? buildGraphicDropdown("ccState", "cc_state", ccStateFilter, stateOpts, "#16a34a") : ""}
          </div>
          <div style="display:flex;align-items:center;gap:6px;">
            <button type="button" class="btn-secondary" onclick="${expFn}">Expand All</button>
            <button type="button" class="btn-secondary" onclick="${colFn}">Collapse All</button>
          </div>
        `;
      }

      renderCcBodyOnly(animateBody);
    }

    function renderCcBodyOnly(animate = false) {
      const target = document.getElementById("ccTabBody");
      if (!target) return;
      const animClass = animate ? "animate-stage" : "";

      if (activeCcTab === "fastconnect") {
        const fcFilter = (arr) => (arr || []).filter(x => {
          if (ccTenancyFilter !== "ALL" && x.tenancy_id && x.tenancy_id !== ccTenancyFilter) return false;
          if (ccRegionFilter !== "ALL" && x.region !== ccRegionFilter) return false;
          if (ccCompartmentFilter !== "ALL" && x.compartment_name !== ccCompartmentFilter) return false;
          if (ccStateFilter !== "ALL" && x.lifecycle_state !== ccStateFilter) return false;
          const q = ccSearchFilter.trim().toLowerCase();
          return !q || `${x.display_name || ""} ${x.type || ""} ${x.provider_name || ""} ${x.gateway_name || ""} ${x.location_name || ""} ${x.compartment_name || ""}`.toLowerCase().includes(q);
        });
        const vcs = fcFilter(ccData.virtual_circuits);
        const ccgs = fcFilter(ccData.cross_connect_groups);
        const ccs = fcFilter(ccData.cross_connects);
        window.toggleFcItem = window.toggleFcItem || function(key) {
          const isOpen = expandedFcItems.has(key);
          if (isOpen) expandedFcItems.delete(key);
          else expandedFcItems.add(key);
          const card = Array.from(document.querySelectorAll(".fc-item-card")).find(el => el.getAttribute("data-fc-item") === key);
          if (card) { card.classList.toggle("expanded", !isOpen); return; }
          renderCcBodyOnly(false);
        };
        window.setFcInnerTab = window.setFcInnerTab || function(id, tab) {
          fcInnerTab[id] = tab;
          renderCcBodyOnly(false);
        };
        window.expandAllFc = window.expandAllFc || function() {
          document.querySelectorAll(".fc-item-card").forEach(el => { const k = el.getAttribute("data-fc-item"); if (k) expandedFcItems.add(k); });
          renderCcBodyOnly(false);
        };
        window.collapseAllFc = window.collapseAllFc || function() {
          expandedFcItems.clear();
          renderCcBodyOnly(false);
        };

        const subBar = `
          <div class="inner-tabs" style="margin-bottom:12px;">
            <button type="button" class="inner-tab ${fcSubTab === "virtual_circuits" ? "active" : ""}" onclick="fcSubTab='virtual_circuits'; renderCcBodyOnly(false);">${tabIconSvg("fastconnect")}<span>Virtual Circuits</span><span class="tab-count">${vcs.length}</span></button>
            <button type="button" class="inner-tab ${fcSubTab === "cross_connect_groups" ? "active" : ""}" onclick="fcSubTab='cross_connect_groups'; renderCcBodyOnly(false);">${tabIconSvg("drg")}<span>Cross-Connect Groups</span><span class="tab-count">${ccgs.length}</span></button>
            <button type="button" class="inner-tab ${fcSubTab === "cross_connects" ? "active" : ""}" onclick="fcSubTab='cross_connects'; renderCcBodyOnly(false);">${tabIconSvg("apis")}<span>Cross-Connects</span><span class="tab-count">${ccs.length}</span></button>
          </div>
        `;
        let fcListHtml = "";
        if (fcSubTab === "virtual_circuits") {
          fcListHtml = vcs.length === 0
            ? `<div class="empty-state">No OCI FastConnect Virtual Circuits found. Sync your tenancy from Settings → Accounts after creating a Virtual Circuit.</div>`
            : `<div class="vcn-group-list" style="gap:11px;">${vcs.map(vc => {
                const key = `vc::${vc.id}`;
                const isOpen = expandedFcItems.has(key);
                const curTab = fcInnerTab[vc.id] || "details";
                const maps = vc.cross_connect_mappings || [];
                const pfxs = vc.public_prefixes || [];
                const fTabBtn = (tId, label, cnt = null) => `<button type="button" class="inner-tab ${curTab === tId ? "active" : ""}" onclick="event.stopPropagation();setFcInnerTab('${escapeAttr(vc.id)}','${tId}')">${tabIconSvg(tId)}<span>${label}</span>${cnt !== null ? `<span class="tab-count">${cnt}</span>` : ""}</button>`;
                let pHtml = "";
                if (curTab === "details") {
                  pHtml = `<div class="table-wrap"><table><thead><tr><th>Virtual Circuit</th><th>OCID</th><th>Type</th><th>Service Type</th><th>Bandwidth</th><th>DRG</th><th>Provider</th><th>BGP IPv4</th><th>BGP IPv6</th><th>Customer ASN</th><th>Oracle ASN</th><th>BFD</th><th>MTU</th><th>State</th></tr></thead><tbody><tr><td>${escapeHtml(vc.display_name)}</td><td>${formatOcidCopy(vc.id)}</td><td><span class="color-pill pill-vcn">${escapeHtml(vc.type)}</span></td><td>${escapeHtml(vc.service_type)}</td><td><span class="color-pill pill-gw">${escapeHtml(vc.bandwidth_shape_name)}</span></td><td>${escapeHtml(vc.gateway_name)}</td><td>${escapeHtml(vc.provider_name)}</td><td>${statePillHtml(vc.bgp_session_state)}</td><td>${escapeHtml(vc.bgp_ipv6_session_state)}</td><td>${vc.customer_asn ?? "-"}</td><td>${vc.oracle_bgp_asn ?? "-"}</td><td>${vc.is_bfd_enabled ? "Enabled" : "Disabled"}</td><td>${escapeHtml(vc.ip_mtu)}</td><td>${statePillHtml(vc.lifecycle_state)}</td></tr></tbody></table></div>`;
                } else if (curTab === "mappings") {
                  pHtml = maps.length === 0 ? `<div class="empty-state" style="padding:14px;">No Cross-Connect Mappings configured.</div>` : `<div class="table-wrap"><table><thead><tr><th>Cross-Connect / Group</th><th>VLAN</th><th>Customer BGP IP</th><th>Oracle BGP IP</th><th>Customer IPv6</th><th>Oracle IPv6</th></tr></thead><tbody>${maps.map(m => `<tr><td>${formatOcidCopy(m.cross_connect_or_group_id)}</td><td>${m.vlan ?? "-"}</td><td>${escapeHtml(m.customer_bgp_peering_ip)}</td><td>${escapeHtml(m.oracle_bgp_peering_ip)}</td><td>${escapeHtml(m.customer_bgp_peering_ipv6)}</td><td>${escapeHtml(m.oracle_bgp_peering_ipv6)}</td></tr>`).join("")}</tbody></table></div>`;
                } else if (curTab === "prefixes") {
                  pHtml = `<div class="table-wrap"><table><thead><tr><th>Public Prefix CIDR</th><th>Verification State</th></tr></thead><tbody>${pfxs.length ? pfxs.map(p => `<tr><td>${escapeHtml(p.cidr_block)}</td><td>${statePillHtml(p.verification_state)}</td></tr>`).join("") : `<tr><td colspan="2">No public prefixes (Private Virtual Circuit). Routing Policy: ${(vc.routing_policy || []).map(escapeHtml).join(", ") || "Default"}</td></tr>`}</tbody></table></div>`;
                } else if (curTab === "metrics") {
                  pHtml = renderOciMetricsTabHtml("fastconnect", vc.id, "oci_fastconnect");
                } else {
                  const ft = Object.entries(vc.freeform_tags || {});
                  const dt = Object.entries(vc.defined_tags || {});
                  pHtml = (!ft.length && !dt.length) ? `<div class="empty-state" style="padding:14px;">No tags attached.</div>` : `<div class="table-wrap"><table><thead><tr><th>Namespace / Type</th><th>Key</th><th>Value</th></tr></thead><tbody>${ft.map(([k, v]) => `<tr><td>Freeform</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`).join("")}${dt.flatMap(([ns, obj]) => Object.entries(obj || {}).map(([k, v]) => `<tr><td>${escapeHtml(ns)}</td><td>${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`)).join("")}</tbody></table></div>`;
                }
                return `
                  <div class="vcn-group-card fc-item-card ${isOpen ? "expanded" : ""}" data-fc-item="${escapeAttr(key)}">
                    <button type="button" class="vcn-group-header" onclick="toggleFcItem('${escapeAttr(key)}')">
                      <div class="vcn-group-left">${chevronSvg()}${ociMonDotHtml(vc.id, vc.display_name, "FastConnect")}<span class="vcn-group-title">${escapeHtml(vc.display_name)}</span><span class="color-pill pill-vcn">${escapeHtml(vc.type)}</span><span class="color-pill pill-gw">${escapeHtml(vc.bandwidth_shape_name)}</span></div>
                      <div class="vcn-group-right"><span class="color-pill pill-rt">DRG: ${escapeHtml(vc.gateway_name)}</span><span class="color-pill pill-comp">${escapeHtml(vc.compartment_name)}</span>${statePillHtml(vc.bgp_session_state)}${statePillHtml(vc.lifecycle_state)}</div>
                    </button>
                    <div class="vcn-group-body">
                      <div class="inner-tabs" style="margin-bottom:12px;">${fTabBtn("details", "Details")}${fTabBtn("mappings", "BGP & Mappings", maps.length)}${fTabBtn("prefixes", "Prefixes & Routing", pfxs.length)}${fTabBtn("metrics", "Metrics")}${fTabBtn("tags", "Tags")}</div>
                      <div class="tab-panel-smooth">${pHtml}</div>
                    </div>
                  </div>`;
              }).join("")}</div>`;
        } else if (fcSubTab === "cross_connect_groups") {
          fcListHtml = ccgs.length === 0
            ? `<div class="empty-state">No Cross-Connect Groups found.</div>`
            : `<div class="vcn-group-list" style="gap:11px;">${ccgs.map(g => {
                const key = `ccg::${g.id}`;
                const isOpen = expandedFcItems.has(key);
                return `
                  <div class="vcn-group-card fc-item-card ${isOpen ? "expanded" : ""}" data-fc-item="${escapeAttr(key)}">
                    <button type="button" class="vcn-group-header" onclick="toggleFcItem('${escapeAttr(key)}')">
                      <div class="vcn-group-left">${chevronSvg()}${ociMonDotHtml(g.id, g.display_name, "Cross Connect Group")}<span class="vcn-group-title">${escapeHtml(g.display_name)}</span><span class="color-pill pill-vcn">MACsec: ${escapeHtml(g.macsec_state)}</span></div>
                      <div class="vcn-group-right"><span class="color-pill pill-comp">${escapeHtml(g.compartment_name)}</span><span class="color-pill pill-neutral">${escapeHtml(g.region)}</span>${statePillHtml(g.lifecycle_state)}</div>
                    </button>
                    <div class="vcn-group-body"><div class="table-wrap"><table><thead><tr><th>Name</th><th>OCID</th><th>Customer Ref</th><th>Physical Device</th><th>Logical Device</th><th>Min Links</th><th>QoS</th><th>Created</th><th>State</th></tr></thead><tbody><tr><td>${escapeHtml(g.display_name)}</td><td>${formatOcidCopy(g.id)}</td><td>${escapeHtml(g.customer_reference_name)}</td><td>${escapeHtml(g.oci_physical_device_name)}</td><td>${escapeHtml(g.oci_logical_device_name)}</td><td>${g.minimum_links ?? "-"}</td><td>${g.is_qos_enabled ? "Enabled" : "Disabled"}</td><td>${escapeHtml(formatUtc(g.time_created))}</td><td>${statePillHtml(g.lifecycle_state)}</td></tr></tbody></table></div></div>
                  </div>`;
              }).join("")}</div>`;
        } else {
          fcListHtml = ccs.length === 0
            ? `<div class="empty-state">No Cross-Connects found.</div>`
            : `<div class="vcn-group-list" style="gap:11px;">${ccs.map(cc => {
                const key = `cc::${cc.id}`;
                const isOpen = expandedFcItems.has(key);
                const st = cc.status_info || {};
                return `
                  <div class="vcn-group-card fc-item-card ${isOpen ? "expanded" : ""}" data-fc-item="${escapeAttr(key)}">
                    <button type="button" class="vcn-group-header" onclick="toggleFcItem('${escapeAttr(key)}')">
                      <div class="vcn-group-left">${chevronSvg()}${ociMonDotHtml(cc.id, cc.display_name, "Cross Connect")}<span class="vcn-group-title">${escapeHtml(cc.display_name)}</span><span class="color-pill pill-gw">${escapeHtml(cc.port_speed_shape_name)}</span></div>
                      <div class="vcn-group-right"><span class="color-pill pill-subnet">${escapeHtml(cc.location_name)}</span><span class="color-pill pill-comp">${escapeHtml(cc.compartment_name)}</span>${statePillHtml(st.interface_state || cc.lifecycle_state)}</div>
                    </button>
                    <div class="vcn-group-body"><div class="table-wrap"><table><thead><tr><th>Name</th><th>OCID</th><th>Group</th><th>Location</th><th>Port</th><th>Speed</th><th>Interface State</th><th>Light Level</th><th>Encryption</th><th>State</th></tr></thead><tbody><tr><td>${escapeHtml(cc.display_name)}</td><td>${formatOcidCopy(cc.id)}</td><td>${escapeHtml(cc.cross_connect_group_name)}</td><td>${escapeHtml(cc.location_name)}</td><td>${escapeHtml(cc.port_name)}</td><td>${escapeHtml(cc.port_speed_shape_name)}</td><td>${statePillHtml(st.interface_state)}</td><td>${escapeHtml(st.light_level_indicator || "-")} (${st.light_level_ind_bm ?? "-"} dBm)</td><td>${escapeHtml(st.encryption_status || "-")}</td><td>${statePillHtml(cc.lifecycle_state)}</td></tr></tbody></table></div></div>
                  </div>`;
              }).join("")}</div>`;
        }
        target.innerHTML = `<div class="${animClass}">${subBar}${fcListHtml}</div>`;
        return;
      }

      if (ociTenancies.length === 0) {
        target.innerHTML = `
          <div class="empty-state ${animClass}">
            No Oracle Cloud tenancy onboarded yet.<br/>
            Go to Settings or click the Oracle Cloud logo above to authenticate a tenancy, then click Sync Now.
          </div>
        `;
        return;
      }

      if (activeCcTab === "drg") {
        const drgItems = filterDrgList(ccData.drgs || []);
        if (!drgItems.length) {
          target.innerHTML = `
            <div class="empty-state ${animClass}" style="padding:20px;">
              No Dynamic Routing Gateways (DRGs) found for the selected filter. Click <strong>Sync Now</strong> to refresh live DRG attachments, route tables, and route distributions from OCI.
            </div>
          `;
          return;
        }
        target.innerHTML = `<div class="${animClass} vcn-group-list">${drgItems.map(renderDrgCard).join("")}</div>`;
        return;
      }

      if (activeCcTab === "apis") {
        const apiItems = (ccData.apis || []).filter(a => {
          if (ccTenancyFilter !== "ALL" && a.tenancy_id && a.tenancy_id !== ccTenancyFilter) return false;
          if (ccRegionFilter !== "ALL" && a.region !== ccRegionFilter) return false;
          if (ccCompartmentFilter !== "ALL" && a.compartment_name !== ccCompartmentFilter) return false;
          if (ccStateFilter !== "ALL" && a.lifecycle_state !== ccStateFilter) return false;
          const q = ccSearchFilter.trim().toLowerCase();
          return !q || `${a.display_name} ${a.specification_type} ${a.compartment_name} ${a.region}`.toLowerCase().includes(q);
        });
        if (!apiItems.length) {
          target.innerHTML = `<div class="empty-state ${animClass}" style="padding:20px;">No OCI APIs found in your synced tenancy. Create an API under OCI API Gateway and click Sync Now.</div>`;
          return;
        }
        window._ccApiExp = window._ccApiExp || new Set();
        window._ccApiInnerTab = window._ccApiInnerTab || {};
        target.innerHTML = `<div class="${animClass} vcn-group-list">${apiItems.map((api, idx) => {
          const isOpen = window._ccApiExp.has(api.id);
          const curTab = window._ccApiInnerTab[api.id] || "details";
          const deps = api.deployments || [];
          const cas = api.certificate_authorities || [];
          const mon = api.monitoring || {};
          let panelHtml = "";
          if (curTab === "details") {
            panelHtml = `
              <div class="line-section inst-card-place">
                <div class="line-section-head"><span style="color:var(--comp-accent);">API Details</span><span class="color-pill pill-comp">${escapeHtml(api.region)}</span></div>
                <div class="line-kv-list">
                  <div class="line-kv-row"><span class="line-kv-label">API Name</span><span class="line-kv-val">${escapeHtml(api.display_name)}</span></div>
                  <div class="line-kv-row"><span class="line-kv-label">Specification Type</span><span class="line-kv-val">${escapeHtml(api.specification_type || "OpenAPI")}</span></div>
                  <div class="line-kv-row"><span class="line-kv-label">Compartment</span><span class="line-kv-val">${escapeHtml(api.compartment_name || "-")}</span></div>
                  <div class="line-kv-row"><span class="line-kv-label">Created</span><span class="line-kv-val">${escapeHtml(formatUtc(api.time_created))}</span></div>
                  <div class="line-kv-row"><span class="line-kv-label">State</span><span class="line-kv-val">${statePillHtml(api.lifecycle_state)}</span></div>
                </div>
              </div>`;
          } else if (curTab === "deployments") {
            panelHtml = `
              <div class="line-section inst-card-net">
                <div class="line-section-head"><span style="color:var(--vcn-accent);">Deployments</span><span class="color-pill pill-vcn">${deps.length} Deployment(s)</span></div>
                <div class="table-wrap"><table>
                  <thead><tr><th>Deployment</th><th>Gateway</th><th>Path Prefix</th><th>Endpoint</th><th>State</th></tr></thead>
                  <tbody>${deps.length ? deps.map(d => `<tr><td>${escapeHtml(d.display_name)}</td><td>${escapeHtml(d.gateway_name)}</td><td><code>${escapeHtml(d.path_prefix)}</code></td><td><code>${escapeHtml(d.endpoint)}</code></td><td>${statePillHtml(d.lifecycle_state)}</td></tr>`).join("") : `<tr><td colspan="5">No deployments found.</td></tr>`}</tbody>
                </table></div>
              </div>`;
          } else if (curTab === "cas") {
            panelHtml = `
              <div class="line-section inst-card-agent">
                <div class="line-section-head"><span style="color:var(--nsg-accent);">Certificate Authorities &amp; TLS</span><span class="color-pill pill-nsg">${cas.length} Gateway(s)</span></div>
                <div class="table-wrap"><table>
                  <thead><tr><th>Gateway</th><th>Certificate OCID</th><th>CA Bundles</th></tr></thead>
                  <tbody>${cas.length ? cas.map(c => `<tr><td>${escapeHtml(c.gateway_name)}</td><td><code>${escapeHtml(c.certificate_id || "-")}</code></td><td>${(c.ca_bundles || []).length ? c.ca_bundles.map(b => escapeHtml(b.certificate_authority_id || b.ca_bundle_id || b.type)).join(", ") : "-"}</td></tr>`).join("") : `<tr><td colspan="3">No certificate authorities attached.</td></tr>`}</tbody>
                </table></div>
              </div>`;
          } else {
            panelHtml = `
              <div class="line-section inst-card-compute">
                <div class="line-section-head"><span style="color:var(--rt-accent);">OCI API Gateway Monitoring (Last 15m)</span></div>
                <div class="line-kv-list">
                  <div class="line-kv-row"><span class="line-kv-label">HTTP Requests</span><span class="line-kv-val">${mon.http_requests ?? "N/A"}</span></div>
                  <div class="line-kv-row"><span class="line-kv-label">HTTP Responses</span><span class="line-kv-val">${mon.http_responses ?? "N/A"}</span></div>
                  <div class="line-kv-row"><span class="line-kv-label">Latency (ms)</span><span class="line-kv-val">${mon.latency_ms ?? "N/A"}</span></div>
                  <div class="line-kv-row"><span class="line-kv-label">Internal Errors</span><span class="line-kv-val">${mon.internal_errors ?? "N/A"}</span></div>
                </div>
              </div>`;
          }
          return `
            <div class="vcn-group-card inst-flat-card ${isOpen ? "expanded" : ""}">
              <button type="button" class="vcn-group-header" onclick="if(window._ccApiExp.has('${escapeAttr(api.id)}'))window._ccApiExp.delete('${escapeAttr(api.id)}');else window._ccApiExp.add('${escapeAttr(api.id)}');renderCcBodyOnly(false);">
                <div class="vcn-group-left">
                  ${chevronSvg()}
                  ${ociMonDotHtml(api.id, api.display_name, "API")}
                  <span style="color:var(--text-primary);font-weight:400;font-size:16.7px;">${escapeHtml(api.display_name)}</span>
                  <span class="color-pill pill-vcn">${escapeHtml(api.specification_type || "OpenAPI")}</span>
                </div>
                <div class="vcn-group-right">
                  <span class="color-pill pill-subnet">${deps.length} Deployment(s)</span>
                  <span class="color-pill pill-comp">Compartment: ${escapeHtml(api.compartment_name)}</span>
                  <span class="color-pill pill-neutral">${escapeHtml(api.region)}</span>
                  ${statePillHtml(api.lifecycle_state)}
                </div>
              </button>
              <div class="vcn-group-body">
                <div class="inner-tabs">
                  <button type="button" class="inner-tab ${curTab === "details" ? "active" : ""}" onclick="event.stopPropagation();window._ccApiInnerTab['${escapeAttr(api.id)}']='details';renderCcBodyOnly(false);">Details</button>
                  <button type="button" class="inner-tab ${curTab === "deployments" ? "active" : ""}" onclick="event.stopPropagation();window._ccApiInnerTab['${escapeAttr(api.id)}']='deployments';renderCcBodyOnly(false);">Deployments <span class="tab-count">${deps.length}</span></button>
                  <button type="button" class="inner-tab ${curTab === "cas" ? "active" : ""}" onclick="event.stopPropagation();window._ccApiInnerTab['${escapeAttr(api.id)}']='cas';renderCcBodyOnly(false);">Certificate authorities</button>
                  <button type="button" class="inner-tab ${curTab === "monitoring" ? "active" : ""}" onclick="event.stopPropagation();window._ccApiInnerTab['${escapeAttr(api.id)}']='monitoring';renderCcBodyOnly(false);">Monitoring</button>
                </div>
                ${panelHtml}
              </div>
            </div>`;
        }).join("")}</div>`;
        return;
      }

      if (activeCcTab === "gateways") {
        const gwItems = (ccData.api_gateways || []).filter(g => {
          if (ccTenancyFilter !== "ALL" && g.tenancy_id && g.tenancy_id !== ccTenancyFilter) return false;
          if (ccRegionFilter !== "ALL" && g.region !== ccRegionFilter) return false;
          if (ccCompartmentFilter !== "ALL" && g.compartment_name !== ccCompartmentFilter) return false;
          if (ccStateFilter !== "ALL" && g.lifecycle_state !== ccStateFilter) return false;
          const q = ccSearchFilter.trim().toLowerCase();
          return !q || `${g.display_name} ${g.hostname} ${(g.ip_addresses || []).join(" ")} ${g.subnet_name} ${g.endpoint_type}`.toLowerCase().includes(q);
        });
        if (!gwItems.length) {
          target.innerHTML = `<div class="empty-state ${animClass}" style="padding:20px;">No OCI API Gateways found in your synced tenancy. Create an API Gateway in OCI and click Sync Now.</div>`;
          return;
        }
        window._ccGwExp = window._ccGwExp || new Set();
        target.innerHTML = `<div class="${animClass} vcn-group-list">${gwItems.map(gw => {
          const isOpen = window._ccGwExp.has(gw.id);
          const deps = gw.deployments || [];
          const m = gw.metrics || {};
          return `
            <div class="vcn-group-card inst-flat-card ${isOpen ? "expanded" : ""}">
              <button type="button" class="vcn-group-header" onclick="if(window._ccGwExp.has('${escapeAttr(gw.id)}'))window._ccGwExp.delete('${escapeAttr(gw.id)}');else window._ccGwExp.add('${escapeAttr(gw.id)}');renderCcBodyOnly(false);">
                <div class="vcn-group-left">
                  ${chevronSvg()}
                  ${ociMonDotHtml(gw.id, gw.display_name, "API Gateway")}
                  <span style="color:var(--text-primary);font-weight:400;font-size:16.7px;">${escapeHtml(gw.display_name)}</span>
                  <span class="color-pill ${gw.endpoint_type === "PUBLIC" ? "pill-gw" : "pill-subnet"}">${escapeHtml(gw.endpoint_type)}</span>
                  <span class="color-pill pill-neutral">${escapeHtml((gw.ip_addresses || []).join(", ") || gw.hostname || "-")}</span>
                </div>
                <div class="vcn-group-right">
                  <span class="color-pill pill-vcn">${deps.length} Deployment(s)</span>
                  <span class="color-pill pill-subnet">Subnet: ${escapeHtml(gw.subnet_name || "-")}</span>
                  <span class="color-pill pill-comp">Compartment: ${escapeHtml(gw.compartment_name)}</span>
                  ${statePillHtml(gw.lifecycle_state)}
                </div>
              </button>
              <div class="vcn-group-body">
                <div class="inst-detail-grid">
                  <div class="line-section inst-card-net">
                    <div class="line-section-head"><span style="color:var(--vcn-accent);">Gateway Endpoints &amp; Security</span></div>
                    <div class="line-kv-list">
                      <div class="line-kv-row"><span class="line-kv-label">Hostname</span><span class="line-kv-val"><code>${escapeHtml(gw.hostname || "-")}</code></span></div>
                      <div class="line-kv-row"><span class="line-kv-label">IP Address(es)</span><span class="line-kv-val"><code>${escapeHtml((gw.ip_addresses || []).join(", ") || "-")}</code></span></div>
                      <div class="line-kv-row"><span class="line-kv-label">Subnet / NSGs</span><span class="line-kv-val">${escapeHtml(gw.subnet_name || "-")} / ${escapeHtml((gw.nsg_names || []).join(", ") || "None")}</span></div>
                      <div class="line-kv-row"><span class="line-kv-label">Applied Certificate</span><span class="line-kv-val">${gw.certificate_info && (gw.certificate_info.name || gw.certificate_info.valid_to) ? renderOciCertPillHtml(gw.certificate_info) : `<code>${escapeHtml(gw.certificate_id || "Oracle Managed")}</code>`}</span></div>
                      ${gw.certificate_info && (gw.certificate_info.valid_from || gw.certificate_info.valid_to) ? `<div class="line-kv-row"><span class="line-kv-label">Certificate Validity</span><span class="line-kv-val">${gw.certificate_info.valid_from ? escapeHtml(formatUtc(gw.certificate_info.valid_from)) : "-"} → ${gw.certificate_info.valid_to ? escapeHtml(formatUtc(gw.certificate_info.valid_to)) : "-"} (${gw.certificate_info.days_remaining ?? "-"}d left)</span></div>` : ""}
                    </div>
                  </div>
                  <div class="line-section inst-card-compute">
                    <div class="line-section-head"><span style="color:var(--rt-accent);">Live Gateway Metrics (15m)</span></div>
                    <div class="line-kv-list">
                      <div class="line-kv-row"><span class="line-kv-label">HTTP Requests</span><span class="line-kv-val">${m.http_requests ?? "N/A"}</span></div>
                      <div class="line-kv-row"><span class="line-kv-label">HTTP Responses</span><span class="line-kv-val">${m.http_responses ?? "N/A"}</span></div>
                      <div class="line-kv-row"><span class="line-kv-label">Avg Latency (ms)</span><span class="line-kv-val">${m.latency_ms ?? "N/A"}</span></div>
                      <div class="line-kv-row"><span class="line-kv-label">Internal Errors</span><span class="line-kv-val">${m.internal_errors ?? "N/A"}</span></div>
                    </div>
                  </div>
                </div>
              </div>
            </div>`;
        }).join("")}</div>`;
        return;
      }

      const items = filterIpsecList(ccData.ipsec_connections || []);
      const cpes = (ccData.cpes || []).filter(c => {
        if (ccRegionFilter !== "ALL" && c.region !== ccRegionFilter) return false;
        if (ccCompartmentFilter !== "ALL" && c.compartment_name !== ccCompartmentFilter) return false;
        const q = ccSearchFilter.trim().toLowerCase();
        return !q || [c.display_name, c.ip_address, c.cpe_device_shape_name, c.compartment_name].join(" ").toLowerCase().includes(q);
      });

      if (items.length === 0) {
        const syncedRegs = Array.from(new Set(
          (ccData.sync_info?.tenancy_results || []).flatMap(r => r.regions || [])
        ));
        const regScopeText = ccRegionFilter !== "ALL"
          ? ccRegionFilter
          : (syncedRegs.length ? syncedRegs.join(", ") : "synced regions");
        const emptyHtml = `
          <div class="empty-state" style="padding:20px;margin-bottom:12px;">
            No Site-to-Site IPsec connections exist yet in your synced Oracle Cloud tenancy (<span style="color:var(--text-primary);">${escapeHtml(regScopeText)}</span>). Click Sync Now after creating an IPsec connection in OCI.
          </div>
        `;
        const cpeSection = cpes.length === 0 ? "" : `
          <div class="table-wrap" style="border:1px solid var(--border-color);border-radius:8px;margin-bottom:12px;">
            <table>
              <thead><tr><th>CPE Name</th><th>IP Address</th><th>Access</th><th>Device Shape</th><th>Compartment</th><th>Region</th><th>Created</th></tr></thead>
              <tbody>
                ${cpes.map(c => `
                  <tr>
                    <td>${escapeHtml(c.display_name)}</td>
                    <td><span class="color-pill pill-rt">${escapeHtml(c.ip_address || "-")}</span></td>
                    <td>${c.is_private ? "Private" : "Public"}</td>
                    <td>${escapeHtml(c.cpe_device_shape_name || "-")}</td>
                    <td><span class="color-pill pill-comp">${escapeHtml(c.compartment_name || "-")}</span></td>
                    <td>${escapeHtml(c.region || "-")}</td>
                    <td>${escapeHtml(formatUtc(c.time_created))}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        `;
        target.innerHTML = `<div class="${animClass}">${emptyHtml}${cpeSection}</div>`;
        return;
      }

      target.innerHTML = `<div class="${animClass} vcn-group-list">${items.map(renderIpsecCard).join("")}</div>`;
    }

