/* ============================================================================
 * Oracle Cloud (OCI) Executive Excel Report (frontend/oci_excel_report.js)
 * First sheet: 00_Dashboard_Summary (Service counts, Active/Free/State, Cost + Rotator Graph)
 * Separate OCI sheets: 01_VCN through 15_Cost_Analysis
 * Downloads native .xlsx workbook with embedded Excel Doughnut & Bar Charts.
 * Zero mock data.
 * ============================================================================ */

let ociExcelData = { sync_time: "", tenancies: [], regions: [], dashboard_services: [], cost_summary: {}, summary: [], sheets: {} };
let ociExcelTenancy = "ALL";
let ociExcelRegion = "ALL";
let ociExcelActiveSheet = "00_Dashboard_Summary";
let ociExcelViewOpen = false;
let ociExcelLoading = false;
let ociExcelSearch = "";

const OCI_EXCEL_COLORS = ["#38B000", "#0284c7", "#7c3aed", "#d97706", "#0d9488", "#db2777", "#6366f1", "#ea580c", "#16a34a", "#0ea5e9", "#9333ea", "#f59e0b", "#14b8a6", "#e11d48"];

async function fetchOciExcelReport(openView = false) {
  ociExcelLoading = true;
  if (openView) ociExcelViewOpen = true;
  if (typeof currentPage !== "undefined" && currentPage === "Reports") renderPage(false);
  try {
    const qs = new URLSearchParams({ tenancy: ociExcelTenancy, region: ociExcelRegion, _ts: String(Date.now()) });
    const res = await fetch(`${API_BASE}/reports/oci-excel/data?${qs.toString()}`, { cache: "no-store" });
    if (res.ok) {
      ociExcelData = await res.json();
    }
  } catch (e) {
    // ignore
  } finally {
    ociExcelLoading = false;
    if (typeof currentPage !== "undefined" && currentPage === "Reports") renderPage(false);
  }
}

function downloadOciExcelWorkbook() {
  const qs = new URLSearchParams({ tenancy: ociExcelTenancy, region: ociExcelRegion, _ts: String(Date.now()) });
  const a = document.createElement("a");
  a.href = `${API_BASE}/reports/oci-excel/download?${qs.toString()}`;
  a.download = "OCI_Tenancy_Infrastructure_Report.xlsx";
  document.body.appendChild(a);
  a.click();
  a.remove();
}

if (typeof document !== "undefined" && !document.getElementById("ociExcelSmoothStyle")) {
  const st = document.createElement("style");
  st.id = "ociExcelSmoothStyle";
  st.textContent = `
    @keyframes ociExcelReveal {
      from { opacity: 0; transform: translateY(6px); }
      to { opacity: 1; transform: translateY(0); }
    }
    .oci-excel-smooth-card {
      animation: ociExcelReveal 0.3s cubic-bezier(0.22, 1, 0.36, 1);
    }
    .oci-excel-row-bar {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 5px 8px;
      border-radius: 8px;
      cursor: pointer;
      transition: background 0.22s ease, transform 0.22s ease;
    }
    .oci-excel-row-bar:hover {
      background: var(--bg-card-tint);
      transform: translateX(3px);
    }
    .oci-excel-slice {
      cursor: pointer;
      transition: stroke-width 0.25s cubic-bezier(0.22, 1, 0.36, 1), opacity 0.25s ease;
    }
    .oci-excel-slice:hover {
      stroke-width: 26;
    }
  `;
  document.head.appendChild(st);
}

function _setOciExcelHover(idx) {
  const svcs = ociExcelData.dashboard_services || [];
  const total = svcs.reduce((acc, s) => acc + (Number(s.total) || 0), 0);
  const centerNum = document.getElementById("ociExcelRotatorNum");
  const centerLbl = document.getElementById("ociExcelRotatorLbl");
  if (!centerNum || !centerLbl) return;
  centerNum.style.transition = "opacity 0.18s ease";
  centerLbl.style.transition = "opacity 0.18s ease";
  if (idx >= 0 && svcs[idx]) {
    const s = svcs[idx];
    const pct = total > 0 ? Math.round(((Number(s.total) || 0) / total) * 100) : 0;
    centerNum.textContent = String(s.total || 0);
    centerLbl.textContent = `${s.component} (${pct}%)`;
  } else {
    centerNum.textContent = String(total);
    centerLbl.textContent = "Total OCI Resources";
  }
}

function _renderOciExcelRotatorGraph() {
  const svcs = ociExcelData.dashboard_services || [];
  const total = svcs.reduce((acc, s) => acc + (Number(s.total) || 0), 0);
  const maxVal = Math.max(1, ...svcs.map(s => Number(s.total) || 0));
  const r = 68, cx = 92, cy = 92, circ = 2 * Math.PI * r;
  let offset = 0;

  const slicesHtml = total === 0
    ? `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="var(--border-color)" stroke-width="22" />`
    : svcs.map((s, idx) => {
        const val = Number(s.total) || 0;
        if (val <= 0) return "";
        const dash = (val / total) * circ;
        const gap = circ - dash;
        const color = OCI_EXCEL_COLORS[idx % OCI_EXCEL_COLORS.length];
        const seg = `
          <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${color}" stroke-width="22"
                  class="oci-excel-slice"
                  stroke-dasharray="${dash.toFixed(2)} ${gap.toFixed(2)}"
                  stroke-dashoffset="${(-offset).toFixed(2)}"
                  onmouseenter="_setOciExcelHover(${idx})"
                  onmouseleave="_setOciExcelHover(-1)" />
        `;
        offset += dash;
        return seg;
      }).join("");

  const barsHtml = svcs.map((s, idx) => {
    const val = Number(s.total) || 0;
    const pct = total > 0 ? Math.round((val / total) * 100) : 0;
    const barW = val > 0 ? Math.max(4, Math.round((val / maxVal) * 100)) : 0;
    const color = OCI_EXCEL_COLORS[idx % OCI_EXCEL_COLORS.length];
    return `
      <div class="oci-excel-row-bar"
           onmouseenter="_setOciExcelHover(${idx})" onmouseleave="_setOciExcelHover(-1)">
        <span class="dot-indicator" style="background:${color};flex-shrink:0;"></span>
        <span style="min-width:195px;font-size:12.5px;color:var(--text-primary);">${escapeHtml(s.component)}</span>
        <div style="flex:1;height:8px;border-radius:999px;background:var(--bg-subtle);overflow:hidden;">
          <div style="width:${barW}%;height:100%;background:${color};border-radius:999px;transition:width 0.45s cubic-bezier(0.22, 1, 0.36, 1);"></div>
        </div>
        <span style="min-width:74px;text-align:right;font-size:12px;color:var(--text-muted);">${val} (${pct}%)</span>
      </div>
    `;
  }).join("");

  const cs = ociExcelData.cost_summary || {};
  const costSvcs = cs.services || [];
  const maxCost = Math.max(0.0001, ...costSvcs.map(c => Number(c.cost_inr) || 0));

  return `
    <div class="oci-excel-smooth-card" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:12px;">
      <div class="fw-panel-card" style="padding:14px 16px;">
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">
          <span style="font-size:14px;color:var(--text-primary);">OCI Service &amp; Resource Breakdown</span>
          <span class="sync-chip">${svcs.length} Components · ${total} Total</span>
        </div>
        <div style="display:grid;grid-template-columns:190px minmax(0,1fr);gap:12px;align-items:center;">
          <div style="position:relative;width:184px;height:184px;margin:0 auto;">
            <svg width="184" height="184" viewBox="0 0 184 184" style="transform:rotate(-90deg);">${slicesHtml}</svg>
            <div style="position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;pointer-events:none;text-align:center;padding:12px;">
              <div id="ociExcelRotatorNum" style="font-size:22px;color:var(--text-primary);">${total}</div>
              <div id="ociExcelRotatorLbl" style="font-size:11px;color:var(--text-muted);line-height:1.2;">Total OCI Resources</div>
            </div>
          </div>
          <div style="display:flex;flex-direction:column;gap:2px;max-height:240px;overflow:auto;">${barsHtml || `<div class="field-hint">No resources synced</div>`}</div>
        </div>
      </div>

      <div class="fw-panel-card" style="padding:14px 16px;">
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">
          <span style="font-size:14px;color:var(--text-primary);">OCI 30-Day Cost Breakdown</span>
          <span class="color-pill pill-vcn">${escapeHtml(String(cs.total_cost ?? 0))} ${escapeHtml(cs.currency || "SGD")} (₹${escapeHtml(String(cs.total_cost_inr ?? 0))} INR)</span>
        </div>
        <div style="display:flex;flex-direction:column;gap:6px;">
          ${costSvcs.length === 0 ? `<div class="field-hint">No cost data synced yet.</div>` : costSvcs.map((c, i) => {
            const inr = Number(c.cost_inr) || 0;
            const w = Math.max(4, Math.round((inr / maxCost) * 100));
            const color = OCI_EXCEL_COLORS[(i + 1) % OCI_EXCEL_COLORS.length];
            return `
              <div style="display:flex;align-items:center;gap:10px;font-size:12.5px;">
                <span style="min-width:140px;color:var(--text-primary);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(c.service)}</span>
                <div style="flex:1;height:8px;border-radius:999px;background:var(--bg-subtle);overflow:hidden;">
                  <div style="width:${w}%;height:100%;background:${color};border-radius:999px;transition:width 0.45s cubic-bezier(0.22, 1, 0.36, 1);"></div>
                </div>
                <span style="min-width:85px;text-align:right;color:var(--text-muted);">₹${inr.toFixed(2)}</span>
              </div>
            `;
          }).join("")}
        </div>
      </div>
    </div>
  `;
}

function _renderDashboardSheetHtml() {
  const dashSvcs = ociExcelData.dashboard_services || [];
  const cs = ociExcelData.cost_summary || {};
  const costSvcs = cs.services || [];

  return `
    <div style="display:flex;flex-direction:column;gap:14px;">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th style="background:#38B000;color:#ffffff;">Service Category</th>
              <th style="background:#38B000;color:#ffffff;">Component</th>
              <th style="background:#38B000;color:#ffffff;">Total Count</th>
              <th style="background:#38B000;color:#ffffff;">Active / Attached</th>
              <th style="background:#38B000;color:#ffffff;">Inactive / Free</th>
              <th style="background:#38B000;color:#ffffff;">Status Summary</th>
              <th style="background:#38B000;color:#ffffff;">Sheet</th>
            </tr>
          </thead>
          <tbody>
            ${dashSvcs.map(s => `
              <tr style="cursor:pointer;" onclick="ociExcelActiveSheet='${escapeAttr(s.sheet)}';renderPage(false);">
                <td>${escapeHtml(s.category)}</td>
                <td style="color:var(--text-primary);">${escapeHtml(s.component)}</td>
                <td><span class="color-pill pill-vcn">${s.total}</span></td>
                <td><span class="status-pill status-enabled">${s.active}</span></td>
                <td><span class="color-pill ${s.inactive_or_free > 0 ? "pill-rt" : "pill-neutral"}">${s.inactive_or_free}</span></td>
                <td>${escapeHtml(s.status)}</td>
                <td><code>${escapeHtml(s.sheet)}</code></td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>

      ${costSvcs.length ? `
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th style="background:#38B000;color:#ffffff;">OCI Service</th>
                <th style="background:#38B000;color:#ffffff;">Resources</th>
                <th style="background:#38B000;color:#ffffff;">SKUs</th>
                <th style="background:#38B000;color:#ffffff;">Cost (${escapeHtml(cs.currency || "SGD")})</th>
                <th style="background:#38B000;color:#ffffff;">Cost (INR)</th>
                <th style="background:#38B000;color:#ffffff;">Daily Rate (INR)</th>
                <th style="background:#38B000;color:#ffffff;">Weekly Est (INR)</th>
              </tr>
            </thead>
            <tbody>
              ${costSvcs.map(c => `
                <tr>
                  <td>${escapeHtml(c.service)}</td>
                  <td>${c.resource_count || 0}</td>
                  <td>${c.sku_count || 0}</td>
                  <td>${Number(c.cost || 0).toFixed(4)}</td>
                  <td>₹${Number(c.cost_inr || 0).toFixed(2)}</td>
                  <td>₹${Number(c.daily_rate_inr || 0).toFixed(2)}</td>
                  <td>₹${Number(c.weekly_rate_inr || 0).toFixed(2)}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      ` : ""}
    </div>
  `;
}

function renderOciExcelReportTab(topTabsHtml) {
  const sheets = ociExcelData.sheets || {};
  const tenancies = ociExcelData.tenancies || [];
  const regions = ociExcelData.regions || [];
  const allSheetNames = ["00_Dashboard_Summary", ...Object.keys(sheets)];
  const isDash = ociExcelActiveSheet === "00_Dashboard_Summary";
  const activeRows = isDash ? [] : (sheets[ociExcelActiveSheet] || []);
  const headerCols = activeRows[0] || [];
  const q = ociExcelSearch.trim().toLowerCase();
  const dataRows = activeRows.slice(1).filter(row => !q || row.some(cell => String(cell || "").toLowerCase().includes(q)));

  return `
    <div style="display:flex;flex-direction:column;gap:14px;">
      ${topTabsHtml}
      <div class="fw-panel-card" style="padding:16px 18px;display:flex;flex-direction:column;gap:12px;">
        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;">
          <div>
            <div style="font-size:15.5px;color:var(--text-primary);">Oracle Cloud (OCI) Executive Excel Report</div>
            <div style="font-size:13px;color:var(--text-muted);">First sheet: <code>00_Dashboard_Summary</code> (Inventory, State, Cost &amp; Embedded Excel Charts) + 15 separate OCI resource sheets (<code>.xlsx</code>). Zero mock data.</div>
          </div>
          <span class="sync-chip"><span class="dot-indicator" style="background:#38B000;"></span>${ociExcelData.sync_time ? `Synced: ${escapeHtml(String(ociExcelData.sync_time).replace("T", " ").replace("Z", " UTC"))}` : "Live Local Cache"}</span>
        </div>

        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;padding-top:6px;border-top:1px solid var(--border-color);">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <select class="fw-input" style="width:auto;" onchange="ociExcelTenancy=this.value;fetchOciExcelReport(ociExcelViewOpen);">
              <option value="ALL">All OCI Tenancies</option>
              ${tenancies.map(t => `<option value="${escapeAttr(t)}" ${ociExcelTenancy === t ? "selected" : ""}>${escapeHtml(t)}</option>`).join("")}
            </select>
            <select class="fw-input" style="width:auto;" onchange="ociExcelRegion=this.value;fetchOciExcelReport(ociExcelViewOpen);">
              <option value="ALL">All Regions</option>
              ${regions.map(r => `<option value="${escapeAttr(r)}" ${ociExcelRegion === r ? "selected" : ""}>${escapeHtml(r)}</option>`).join("")}
            </select>
          </div>
          <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
            <button type="button" class="btn-secondary" onclick="fetchOciExcelReport(true)" ${ociExcelLoading ? "disabled" : ""}>
              ${ociExcelLoading ? "Loading..." : "View Report & Rotator Graph"}
            </button>
            <button type="button" class="btn-primary" style="background:#38B000;border-color:#38B000;" onclick="downloadOciExcelWorkbook()">
              Download Excel (.xlsx)
            </button>
          </div>
        </div>
      </div>

      ${ociExcelViewOpen ? `
        ${_renderOciExcelRotatorGraph()}
        <div class="fw-panel-card" style="padding:14px 16px;display:flex;flex-direction:column;gap:12px;">
          <div class="inner-tabs" style="overflow-x:auto;">
            ${allSheetNames.map(sn => {
              const cnt = sn === "00_Dashboard_Summary" ? (ociExcelData.dashboard_services || []).length : Math.max(0, (sheets[sn] || []).length - 1);
              return `
                <button type="button" class="inner-tab ${ociExcelActiveSheet === sn ? "active" : ""}" style="white-space:nowrap;"
                        onclick="ociExcelActiveSheet='${escapeAttr(sn)}';renderPage(false);">
                  <span>${escapeHtml(sn)}</span>
                  <span class="tab-count">${cnt}</span>
                </button>
              `;
            }).join("")}
          </div>

          ${isDash ? _renderDashboardSheetHtml() : `
            <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">
              <span style="font-size:13.5px;color:var(--text-primary);">${escapeHtml(ociExcelActiveSheet)} (${dataRows.length} Row(s))</span>
              <input type="text" class="filter-input" style="min-width:220px;" placeholder="Filter rows in ${escapeAttr(ociExcelActiveSheet)}..." value="${escapeAttr(ociExcelSearch)}" oninput="ociExcelSearch=this.value;renderPage(false);" />
            </div>
            <div class="table-wrap" style="max-height:480px;overflow:auto;">
              <table>
                <thead>
                  <tr>${headerCols.map(c => `<th style="background:#38B000;color:#ffffff;white-space:nowrap;">${escapeHtml(c)}</th>`).join("")}</tr>
                </thead>
                <tbody>
                  ${dataRows.length === 0 ? `<tr><td colspan="${Math.max(1, headerCols.length)}" style="color:var(--text-muted);text-align:center;">No records in ${escapeHtml(ociExcelActiveSheet)}.</td></tr>` : dataRows.map(r => `<tr>${r.map(cell => `<td style="white-space:nowrap;">${escapeHtml(String(cell ?? ""))}</td>`).join("")}</tr>`).join("")}
                </tbody>
              </table>
            </div>
          `}
        </div>
      ` : ""}
    </div>
  `;
}
