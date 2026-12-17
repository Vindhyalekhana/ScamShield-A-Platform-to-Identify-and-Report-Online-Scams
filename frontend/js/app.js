const API = "";

const $ = (selector) => document.querySelector(selector);

let adminToken = null;
let toastTimer = null;
const chartInstances = {};

const SCANNER_CONFIG = {
    url: {
        label: "Website URL to inspect",
        placeholder: "https://example.com or http://192.168.1.10/login/verify",
        button: "Analyse URL"
    },
    message: {
        label: "Suspicious message text to inspect",
        placeholder: "Paste SMS, email, or chat message content...",
        button: "Analyse Message"
    },
    phone: {
        label: "Phone number to validate",
        placeholder: "+919876543210 or +1 (415) 555-0199",
        button: "Check Phone Number"
    }
};


function showToast(message) {
    const toast = $("#toast");
    toast.textContent = message;
    toast.classList.add("show");

    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove("show"), 3000);
}


async function apiRequest(path, options = {}) {
    const response = await fetch(`${API}${path}`, options);
    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
        let detail = "Request failed.";
        if (typeof data.detail === "string") {
            detail = data.detail;
        } else if (Array.isArray(data.detail) && data.detail[0]?.msg) {
            detail = data.detail[0].msg;
        }
        throw new Error(detail);
    }

    return data;
}


function makeCell(text) {
    const cell = document.createElement("td");
    cell.textContent = text ?? "—";
    return cell;
}


function makeStatus(status) {
    const badge = document.createElement("span");
    badge.className = `status status-${status}`;
    badge.textContent = status;
    return badge;
}


function makeRow(values) {
    const row = document.createElement("tr");

    values.forEach(value => {
        const cell = makeCell("");
        if (value instanceof Node) {
            cell.appendChild(value);
        } else {
            cell.textContent = value ?? "—";
        }
        row.appendChild(cell);
    });

    return row;
}


function showEmpty(tbody, message, colspan) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");

    cell.colSpan = colspan;
    cell.className = "empty-state";
    cell.textContent = message;

    row.appendChild(cell);
    tbody.replaceChildren(row);
}


function formatDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return value;
    return date.toLocaleDateString();
}


function updateAdminHeaderState() {
    const badge = $("#header-admin-pill");
    if (adminToken) {
        badge.textContent = "Admin: Authenticated";
        badge.classList.add("unlocked");
    } else {
        badge.textContent = "Admin: Locked";
        badge.classList.remove("unlocked");
    }
}


// NAVIGATION

function navigate(sectionId) {
    document.querySelectorAll(".page-section").forEach(section => {
        section.classList.toggle("active", section.id === sectionId);
    });

    document.querySelectorAll(".nav-item").forEach(button => {
        button.classList.toggle(
            "active",
            button.dataset.section === sectionId
        );
    });

    $("#top-nav").classList.remove("open");
    $("#mobile-menu-toggle").setAttribute("aria-expanded", "false");

    if (sectionId === "dashboard") loadDashboard();
    if (sectionId === "reports") loadReports();
    if (sectionId === "intelligence") loadThreatIntelligence();
    if (sectionId === "blockchain") loadBlockchainPage();
    if (sectionId === "admin" && adminToken) {
        loadAdminReports();
        loadAdminAuditLogs();
    }
}


document.querySelectorAll(".nav-item").forEach(button => {
    button.addEventListener("click", () => navigate(button.dataset.section));
});

document.querySelectorAll("[data-go]").forEach(element => {
    element.addEventListener("click", () => navigate(element.dataset.go));
});

$("#mobile-menu-toggle").addEventListener("click", () => {
    const nav = $("#top-nav");
    const isOpen = nav.classList.toggle("open");
    $("#mobile-menu-toggle").setAttribute("aria-expanded", String(isOpen));
});


// CHARTS

function renderChart(canvasId, fallbackId, config, fallbackText) {
    const canvas = $(`#${canvasId}`);
    const fallback = $(`#${fallbackId}`);

    if (typeof window.Chart !== "function") {
        canvas.classList.add("hidden");
        fallback.textContent = fallbackText;
        fallback.classList.remove("hidden");
        return;
    }

    canvas.classList.remove("hidden");
    fallback.classList.add("hidden");

    if (chartInstances[canvasId]) {
        chartInstances[canvasId].destroy();
    }

    chartInstances[canvasId] = new window.Chart(canvas.getContext("2d"), config);
}


function renderDashboardCharts(publicStats) {
    const statusCounts = publicStats.by_status || { CONFIRMED: 0, PENDING: 0, REJECTED: 0 };
    renderChart(
        "status-chart",
        "status-chart-fallback",
        {
            type: "doughnut",
            data: {
                labels: ["Confirmed", "Pending", "Rejected"],
                datasets: [{
                    data: [statusCounts.CONFIRMED, statusCounts.PENDING, statusCounts.REJECTED],
                    backgroundColor: ["#159C9A", "#EAB308", "#DC2626"],
                    borderWidth: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { position: "bottom" } }
            }
        },
        `Confirmed: ${statusCounts.CONFIRMED} | Pending: ${statusCounts.PENDING} | Rejected: ${statusCounts.REJECTED}`
    );

    const typeCounts = publicStats.by_type || { url: 0, phone: 0, message: 0 };

    renderChart(
        "type-chart",
        "type-chart-fallback",
        {
            type: "doughnut",
            data: {
                labels: ["URL", "Phone", "Message"],
                datasets: [{
                    data: [typeCounts.url, typeCounts.phone, typeCounts.message],
                    backgroundColor: ["#193B65", "#159C9A", "#68778A"],
                    borderWidth: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { position: "bottom" } }
            }
        },
        `URL: ${typeCounts.url} | Phone: ${typeCounts.phone} | Message: ${typeCounts.message}`
    );

    const byDate = publicStats.by_date || [];
    const sortedDates = byDate.map(item => item.date);
    const dateValues = byDate.map(item => item.count);

    renderChart(
        "trend-chart",
        "trend-chart-fallback",
        {
            type: "bar",
            data: {
                labels: sortedDates.length ? sortedDates : ["No reports"],
                datasets: [{
                    label: "Reports",
                    data: dateValues.length ? dateValues : [0],
                    backgroundColor: "#193B65",
                    borderRadius: 6
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: { y: { beginAtZero: true, ticks: { precision: 0 } } }
            }
        },
        sortedDates.length
            ? sortedDates.map((d, i) => `${d}: ${dateValues[i]}`).join(" | ")
            : "No reporting trend data yet."
    );
}


function renderTopTargets(listId, reports, targetType) {
    const list = $(`#${listId}`);
    const counts = new Map();

    reports
        .filter(report => report.input_type === targetType && report.target_value)
        .forEach(report => {
            counts.set(report.target_value, (counts.get(report.target_value) || 0) + 1);
        });

    const sorted = Array.from(counts.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5);

    if (!sorted.length) {
        const empty = document.createElement("li");
        empty.className = "empty-item";
        empty.textContent = `No ${targetType} reports yet.`;
        list.replaceChildren(empty);
        return;
    }

    const items = sorted.map(([target, count]) => {
        const li = document.createElement("li");
        li.className = "indicator-item";

        const label = document.createElement("span");
        label.className = "indicator-target";
        label.textContent = target;

        const badge = document.createElement("span");
        badge.className = "indicator-count";
        badge.textContent = `${count} report${count === 1 ? "" : "s"}`;

        li.append(label, badge);
        return li;
    });

    list.replaceChildren(...items);
}


function renderRecentInvestigations(reports) {
    const container = $("#recent-investigations");
    const recent = reports.slice(0, 5);

    if (!recent.length) {
        const empty = document.createElement("p");
        empty.className = "empty-state";
        empty.textContent = "No reports submitted yet.";
        container.replaceChildren(empty);
        return;
    }

    const cards = recent.map(report => {
        const item = document.createElement("div");
        item.className = "investigation-item";

        const top = document.createElement("div");
        top.className = "investigation-top";

        const idSpan = document.createElement("span");
        idSpan.className = "investigation-id";
        idSpan.textContent = `#${report.id} · ${report.input_type.toUpperCase()}`;

        top.append(idSpan, makeStatus(report.status));

        const target = document.createElement("div");
        target.className = "investigation-target";
        target.textContent = report.target_value || "Message (SHA-256 protected)";

        const bottom = document.createElement("div");
        bottom.className = "investigation-bottom";

        const dateSpan = document.createElement("span");
        dateSpan.textContent = formatDate(report.created_at);

        const viewBtn = document.createElement("button");
        viewBtn.type = "button";
        viewBtn.className = "text-button";
        viewBtn.textContent = "View details";
        viewBtn.addEventListener("click", () => openReportDetail(report.id));

        bottom.append(dateSpan, viewBtn);
        item.append(top, target, bottom);
        return item;
    });

    container.replaceChildren(...cards);
}


// DASHBOARD

async function loadDashboard() {
    try {
        const [reportsData, publicStats, auditData] = await Promise.all([
            apiRequest("/api/reports?limit=100"),
            apiRequest("/api/statistics/public"),
            adminToken
                ? apiRequest("/api/admin/audit-logs?limit=100", {
                    headers: { "X-Admin-Token": adminToken }
                })
                : Promise.resolve(null)
        ]);

        const reports = reportsData.reports || [];
        const activeCounts = publicStats.by_status || { PENDING: 0, CONFIRMED: 0, REJECTED: 0 };

        $("#stat-total").textContent = publicStats.total_reports;
        $("#stat-total-meta").textContent = "All submitted reports";
        $("#stat-confirmed").textContent = activeCounts.CONFIRMED;
        $("#stat-pending").textContent = activeCounts.PENDING;

        const bcContainer = $("#dashboard-blockchain-activity");
        if (auditData) {
            const logs = auditData.audit_logs || [];
            const anchoredCount = logs.filter(e => e.anchor_status === "ANCHORED").length;
            $("#stat-anchored").textContent = anchoredCount;
            $("#stat-anchored-meta").textContent = `Out of ${logs.length} audit event(s)`;

            if (!logs.length) {
                const empty = document.createElement("p");
                empty.className = "empty-state";
                empty.textContent = "No moderation audit events yet.";
                bcContainer.replaceChildren(empty);
            } else {
                const items = logs.slice(0, 4).map(entry => {
                    const row = document.createElement("div");
                    row.className = "indicator-item";

                    const label = document.createElement("span");
                    label.className = "indicator-target";
                    label.textContent = `Event #${entry.id} (${entry.action})`;

                    row.append(label, makeStatus(entry.anchor_status || "PENDING"));
                    return row;
                });
                const list = document.createElement("div");
                list.className = "indicator-list";
                list.append(...items);
                bcContainer.replaceChildren(list);
            }
        } else {
            $("#stat-anchored").textContent = "—";
            $("#stat-anchored-meta").textContent = "Authenticate as admin to load";
            const msg = document.createElement("p");
            msg.className = "empty-state";
            msg.textContent = "Authenticate in Admin Panel to inspect live audit anchors.";
            bcContainer.replaceChildren(msg);
        }

        renderDashboardCharts(publicStats);
        renderTopTargets("top-urls-list", reports, "url");
        renderTopTargets("top-phones-list", reports, "phone");
        renderRecentInvestigations(reports);
    } catch (error) {
        showToast(error.message);
    }
}


// THREAT ANALYZER

document.querySelectorAll(".scanner-tab").forEach(tab => {
    tab.addEventListener("click", () => {
        const mode = tab.dataset.scanner;
        document.querySelectorAll(".scanner-tab").forEach(btn => {
            const active = btn === tab;
            btn.classList.toggle("active", active);
            btn.setAttribute("aria-selected", String(active));
        });

        $("#input-type").value = mode;
        $("#analyze-label").textContent = SCANNER_CONFIG[mode].label;
        $("#analyze-value").placeholder = SCANNER_CONFIG[mode].placeholder;
        $("#analyze-button").textContent = SCANNER_CONFIG[mode].button;
        $("#analyze-error").classList.add("hidden");
    });
});

$("#analyze-clear").addEventListener("click", () => {
    $("#analyze-value").value = "";
    $("#analyze-error").classList.add("hidden");
    $("#analysis-result").classList.add("hidden");
});

$("#analyze-form").addEventListener("submit", async event => {
    event.preventDefault();

    const button = $("#analyze-button");
    const inputType = $("#input-type").value;
    const value = $("#analyze-value").value.trim();
    const errorEl = $("#analyze-error");

    if (!value) {
        errorEl.textContent = "Please enter a value to analyse.";
        errorEl.classList.remove("hidden");
        return;
    }

    errorEl.classList.add("hidden");
    button.disabled = true;
    button.textContent = "Analysing...";

    try {
        const result = await apiRequest("/api/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ input_type: inputType, value })
        });

        let reputation = null;
        if (result.valid) {
            reputation = await apiRequest(
                `/api/reputation/${encodeURIComponent(inputType)}?value=${encodeURIComponent(value)}`
            ).catch(() => null);
        }

        const container = $("#analysis-result");
        container.classList.remove("hidden");

        $("#result-level").textContent = result.risk_level;
        const badge = $("#result-risk-badge");
        badge.className = `risk-pill risk-${result.risk_level}`;
        badge.textContent = result.risk_level;

        $("#result-score").textContent =
            result.risk_score === null ? "N/A" : `${result.risk_score}/100`;

        $("#result-message").textContent = result.score_breakdown
            ? `${result.message} (Local: ${result.score_breakdown.local_score}, External: ${result.score_breakdown.external_score})`
            : result.message;

        const list = $("#result-indicators");
        list.replaceChildren();

        if (!result.indicators.length) {
            const item = document.createElement("li");
            item.textContent = "No indicators returned by the current checks.";
            list.appendChild(item);
        } else {
            result.indicators.forEach(indicator => {
                const item = document.createElement("li");
                const description = indicator.description || indicator.category;
                const terms = indicator.matched_terms || [];
                const sourceLabel = indicator.signal_source === "external_intelligence"
                    ? "External"
                    : "Local";
                const points = typeof indicator.score_contribution === "number"
                    ? ` [+${indicator.score_contribution}]`
                    : "";

                const baseText = terms.length
                    ? `${description} Matched: ${terms.join(", ")}`
                    : description;
                item.textContent = `[${sourceLabel}]${points} ${baseText}`;
                list.appendChild(item);
            });
        }

        const repBox = $("#community-rep-box");
        if (reputation) {
            repBox.classList.remove("hidden");
            const repStatus = $("#rep-status");
            repStatus.className = `status status-${reputation.reputation}`;
            repStatus.textContent = reputation.reputation;
            const confText = typeof reputation.confidence_score === "number"
                ? ` · Confidence: ${reputation.confidence_score}/100 (${reputation.confidence_level})`
                : "";
            $("#rep-summary").textContent =
                `Total reports: ${reputation.total_reports} ` +
                `(Confirmed: ${reputation.confirmed_reports}, Pending: ${reputation.pending_reports}, Rejected: ${reputation.rejected_reports})${confText}`;
        } else {
            repBox.classList.add("hidden");
        }

        const intelBox = $("#external-intel-box");
        const intel = result.external_intelligence;

        if (intel) {
            intelBox.classList.remove("hidden");
            const intelStatus = $("#intel-status");
            intelStatus.className = `status status-${intel.status}`;
            intelStatus.textContent = intel.status;
            const scopeLabel = intel.scope ? ` (${intel.scope})` : "";
            const cacheLabel = intel.cached
                ? ` · Cached at ${formatDate(intel.cached_at)} (checked ${formatDate(intel.checked_at)})`
                : (intel.checked_at ? ` · Checked ${formatDate(intel.checked_at)}` : "");
            $("#intel-provider").textContent =
                `Provider: ${intel.provider || "URLhaus"}${scopeLabel}${cacheLabel}`;

            const statusMessages = {
                FOUND: "Malware-distribution URL match found in URLhaus.",
                NOT_FOUND: "No malware record found in URLhaus.",
                UNAVAILABLE: "URLhaus lookup is currently unavailable. Local heuristic assessment was still completed.",
                NOT_CONFIGURED: "URLhaus API key is not configured on the backend. Local heuristic assessment was still completed."
            };
            $("#intel-message").textContent = statusMessages[intel.status] || intel.message || "";

            const detailsEl = $("#intel-details");
            detailsEl.replaceChildren();

            if (intel.status === "FOUND") {
                detailsEl.classList.remove("hidden");
                const fields = [
                    ["Threat", intel.threat || "Unknown"],
                    ["URL Status", intel.url_status || "Unknown"],
                    ["Date Added", intel.date_added || "Unknown"],
                    ["Tags", intel.tags && intel.tags.length ? intel.tags.join(", ") : "None"]
                ];
                fields.forEach(([label, val]) => {
                    const line = document.createElement("div");
                    line.textContent = `${label}: ${val}`;
                    detailsEl.appendChild(line);
                });
            } else {
                detailsEl.classList.add("hidden");
            }

            $("#intel-disclaimer").textContent =
                "Absence from URLhaus does not establish that a URL is safe or free of phishing.";
        } else {
            intelBox.classList.add("hidden");
        }

        $("#result-disclaimer").textContent =
            result.disclaimer || "This result is not proof of malicious activity.";

        showToast("Analysis completed.");
    } catch (error) {
        errorEl.textContent = error.message;
        errorEl.classList.remove("hidden");
        showToast(error.message);
    } finally {
        button.disabled = false;
        button.textContent = SCANNER_CONFIG[inputType].button;
    }
});


// COMMUNITY REPORTS & REPUTATION

$("#report-form").addEventListener("submit", async event => {
    event.preventDefault();

    const submitBtn = $("#report-submit-btn");
    const inputType = $("#report-type").value;
    const value = $("#report-value").value.trim();
    const reason = $("#report-reason").value.trim();

    submitBtn.disabled = true;
    try {
        await apiRequest("/api/reports", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ input_type: inputType, value, reason })
        });

        $("#report-form").reset();
        showToast("Report submitted for review.");
        await loadReports();
    } catch (error) {
        showToast(error.message);
    } finally {
        submitBtn.disabled = false;
    }
});

$("#reputation-form").addEventListener("submit", async event => {
    event.preventDefault();
    const inputType = $("#rep-lookup-type").value;
    const value = $("#rep-lookup-value").value.trim();

    try {
        const rep = await apiRequest(
            `/api/reputation/${encodeURIComponent(inputType)}?value=${encodeURIComponent(value)}`
        );
        const box = $("#rep-lookup-result");
        box.classList.remove("hidden");

        const badge = $("#rep-lookup-badge");
        badge.className = `status status-${rep.reputation}`;
        badge.textContent = rep.reputation;

        const confText = typeof rep.confidence_score === "number"
            ? ` | Confidence: ${rep.confidence_score}/100 (${rep.confidence_level})`
            : "";
        $("#rep-lookup-counts").textContent =
            `Total: ${rep.total_reports} | Confirmed: ${rep.confirmed_reports} | Pending: ${rep.pending_reports} | Rejected: ${rep.rejected_reports}${confText}`;
        $("#rep-lookup-disclaimer").textContent = rep.disclaimer || "";
    } catch (error) {
        showToast(error.message);
    }
});


async function loadReports() {
    try {
        const data = await apiRequest("/api/reports?limit=100");
        const tbody = $("#reports-table");

        if (!data.reports.length) {
            showEmpty(tbody, "No community reports available.", 6);
            return;
        }

        const rows = data.reports.map(report => {
            const viewBtn = document.createElement("button");
            viewBtn.type = "button";
            viewBtn.className = "text-button";
            viewBtn.textContent = "Details";
            viewBtn.addEventListener("click", () => openReportDetail(report.id));

            return makeRow([
                `#${report.id}`,
                report.input_type.toUpperCase(),
                report.target_value || "Message (SHA-256 protected)",
                report.reason,
                makeStatus(report.status),
                viewBtn
            ]);
        });

        tbody.replaceChildren(...rows);
    } catch (error) {
        showToast(error.message);
    }
}


async function openReportDetail(reportId) {
    try {
        const report = await apiRequest(`/api/reports/${reportId}`);
        const body = $("#modal-body");

        const fields = [
            ["Report ID", `#${report.id}`],
            ["Input Type", report.input_type.toUpperCase()],
            ["Target", report.target_value || "Message (SHA-256 protected)"],
            ["Content Hash", report.content_hash],
            ["Reason", report.reason],
            ["Status", report.status],
            ["Created At", report.created_at],
            ["Moderated At", report.moderated_at || "Not yet moderated"]
        ];

        const rows = fields.map(([label, val]) => {
            const wrapper = document.createElement("div");
            wrapper.className = "detail-row";
            const dt = document.createElement("dt");
            dt.textContent = label;
            const dd = document.createElement("dd");
            dd.textContent = val ?? "—";
            wrapper.append(dt, dd);
            return wrapper;
        });

        body.replaceChildren(...rows);
        $("#report-modal").classList.remove("hidden");
    } catch (error) {
        showToast(error.message);
    }
}

$("#modal-close").addEventListener("click", () => $("#report-modal").classList.add("hidden"));
$("#report-modal").addEventListener("click", event => {
    if (event.target.id === "report-modal") {
        $("#report-modal").classList.add("hidden");
    }
});


// THREAT INTELLIGENCE & BLOCKCHAIN PAGES

async function loadThreatIntelligence() {
    try {
        const publicStats = await apiRequest("/api/statistics/public");
        const container = $("#intel-breakdown");

        const byType = publicStats.by_type || { url: 0, phone: 0, message: 0 };
        const byStatus = publicStats.by_status || { CONFIRMED: 0 };

        const stats = [
            ["URL Reports", byType.url],
            ["Phone Reports", byType.phone],
            ["Message Reports", byType.message],
            ["Confirmed Threats", byStatus.CONFIRMED]
        ];

        const items = stats.map(([label, count]) => {
            const div = document.createElement("div");
            div.className = "breakdown-item";
            const span = document.createElement("span");
            span.textContent = label;
            const strong = document.createElement("strong");
            strong.textContent = String(count);
            div.append(span, strong);
            return div;
        });

        container.replaceChildren(...items);
    } catch (error) {
        showToast(error.message);
    }
}


async function loadBlockchainPage() {
    const container = $("#blockchain-public-summary");
    if (!adminToken) {
        const p = document.createElement("p");
        p.className = "muted";
        p.textContent = "Audit logs and on-chain anchoring controls are restricted to authenticated administrators.";
        const btn = document.createElement("button");
        btn.className = "primary-button";
        btn.textContent = "Go to Admin Panel";
        btn.addEventListener("click", () => navigate("admin"));
        container.replaceChildren(p, btn);
        return;
    }

    try {
        const data = await apiRequest("/api/admin/audit-logs?limit=100", {
            headers: { "X-Admin-Token": adminToken }
        });
        const logs = data.audit_logs || [];
        const anchored = logs.filter(e => e.anchor_status === "ANCHORED").length;
        const verification = data.chain_verification;

        const summary = document.createElement("p");
        summary.className = "muted";
        summary.textContent =
            `Audit events: ${logs.length} | Anchored on-chain: ${anchored} | ` +
            `Chain status: ${verification?.valid ? "Verified" : "Verification failed"}`;

        const btn = document.createElement("button");
        btn.className = "primary-button";
        btn.textContent = "Manage Audit Logs in Admin Panel";
        btn.addEventListener("click", () => navigate("admin"));

        container.replaceChildren(summary, btn);
    } catch (error) {
        showToast(error.message);
    }
}


// ADMIN PANEL

$("#admin-login-form").addEventListener("submit", async event => {
    event.preventDefault();
    const token = $("#admin-token").value.trim();

    try {
        await apiRequest("/api/admin/statistics", {
            headers: { "X-Admin-Token": token }
        });

        adminToken = token;
        updateAdminHeaderState();
        $("#admin-login-card").classList.add("hidden");
        $("#admin-dashboard").classList.remove("hidden");
        $("#admin-token").value = "";

        showToast("Administrator authenticated.");
        await Promise.all([
            loadAdminReports(),
            loadAdminAuditLogs()
        ]);
    } catch (error) {
        adminToken = null;
        updateAdminHeaderState();
        showToast(error.message);
    }
});


async function loadAdminReports() {
    if (!adminToken) return;

    try {
        const data = await apiRequest("/api/reports?limit=100");
        const tbody = $("#admin-reports");
        const pending = data.reports.filter(report => report.status === "PENDING");

        if (!pending.length) {
            showEmpty(tbody, "No pending reports to review.", 5);
            return;
        }

        const rows = pending.map(report => {
            const row = document.createElement("tr");
            row.appendChild(makeCell(`#${report.id}`));
            row.appendChild(makeCell(report.input_type.toUpperCase()));
            row.appendChild(makeCell(report.target_value || "Message (SHA-256 protected)"));
            row.appendChild(makeCell(report.reason));

            const actionCell = document.createElement("td");
            const actions = document.createElement("div");
            actions.className = "admin-actions";

            const confirmButton = document.createElement("button");
            confirmButton.className = "confirm-button";
            confirmButton.textContent = "Confirm";
            confirmButton.addEventListener("click", () => moderateReport(report.id, "CONFIRMED"));

            const rejectButton = document.createElement("button");
            rejectButton.className = "reject-button";
            rejectButton.textContent = "Reject";
            rejectButton.addEventListener("click", () => moderateReport(report.id, "REJECTED"));

            actions.append(confirmButton, rejectButton);
            actionCell.appendChild(actions);
            row.appendChild(actionCell);
            return row;
        });

        tbody.replaceChildren(...rows);
    } catch (error) {
        showToast(error.message);
    }
}


async function moderateReport(reportId, status) {
    if (!adminToken) return;

    const confirmed = window.confirm(
        `Are you sure you want to mark report #${reportId} as ${status}?`
    );
    if (!confirmed) return;

    try {
        await apiRequest(
            `/api/admin/reports/${reportId}?status=${status}`,
            {
                method: "PATCH",
                headers: { "X-Admin-Token": adminToken }
            }
        );

        showToast(`Report #${reportId} ${status.toLowerCase()}.`);
        await Promise.all([
            loadAdminReports(),
            loadAdminAuditLogs(),
            loadDashboard()
        ]);
    } catch (error) {
        showToast(error.message);
    }
}


$("#admin-logout").addEventListener("click", () => {
    adminToken = null;
    updateAdminHeaderState();
    $("#admin-dashboard").classList.add("hidden");
    $("#admin-login-card").classList.remove("hidden");

    showToast("Administrator logged out.");
    loadDashboard();
});


async function loadAdminAuditLogs() {
    if (!adminToken) return;

    try {
        const data = await apiRequest("/api/admin/audit-logs?limit=100", {
            headers: { "X-Admin-Token": adminToken }
        });
        const tbody = $("#admin-audit-logs");
        const logs = data.audit_logs || [];
        const verification = data.chain_verification;

        if (verification) {
            $("#audit-verification-summary").textContent = verification.valid
                ? `Verified (${verification.checked_events} event(s)): ${verification.reason}`
                : `Integrity failure at event #${verification.broken_at_event_id}: ${verification.reason}`;
        }

        if (!logs.length) {
            showEmpty(tbody, "No moderation audit events recorded.", 7);
            return;
        }

        const rows = logs.map(entry => {
            const row = document.createElement("tr");
            row.appendChild(makeCell(`#${entry.id}`));
            row.appendChild(makeCell(`#${entry.report_id}`));
            row.appendChild(makeCell(entry.action));

            const hashCell = makeCell(
                entry.event_hash ? `${entry.event_hash.slice(0, 14)}...` : "—"
            );
            hashCell.className = "hash-cell";
            hashCell.title = entry.event_hash || "";
            row.appendChild(hashCell);

            const anchorCell = makeCell("");
            anchorCell.appendChild(makeStatus(entry.anchor_status || "PENDING"));
            row.appendChild(anchorCell);

            const txCell = makeCell(
                entry.tx_hash ? `${entry.tx_hash.slice(0, 14)}...` : "—"
            );
            txCell.className = "hash-cell";
            txCell.title = entry.tx_hash || "";
            row.appendChild(txCell);

            const controlCell = document.createElement("td");
            const actions = document.createElement("div");
            actions.className = "admin-actions";

            const anchorButton = document.createElement("button");
            anchorButton.className = "anchor-button";
            anchorButton.textContent = entry.anchor_status === "ANCHORED" ? "Anchored" : "Anchor";
            anchorButton.disabled = entry.anchor_status === "ANCHORED";
            anchorButton.addEventListener("click", () => anchorAuditEvent(entry.id));

            actions.appendChild(anchorButton);
            controlCell.appendChild(actions);
            row.appendChild(controlCell);
            return row;
        });

        tbody.replaceChildren(...rows);
    } catch (error) {
        showToast(error.message);
    }
}


async function anchorAuditEvent(eventId) {
    if (!adminToken) return;

    try {
        const result = await apiRequest(`/api/admin/audit-logs/${eventId}/anchor`, {
            method: "POST",
            headers: { "X-Admin-Token": adminToken }
        });

        showToast(result.message || `Anchor status: ${result.status}`);
        await loadAdminAuditLogs();
    } catch (error) {
        showToast(error.message);
    }
}


$("#verify-audit-chain").addEventListener("click", async () => {
    if (!adminToken) return;

    try {
        const verification = await apiRequest("/api/admin/audit-logs/verify", {
            method: "POST",
            headers: { "X-Admin-Token": adminToken }
        });

        $("#audit-verification-summary").textContent = verification.valid
            ? `Verified (${verification.checked_events} event(s)): ${verification.reason}`
            : `Integrity failure at event #${verification.broken_at_event_id}: ${verification.reason}`;

        showToast(verification.valid ? "Audit chain verified." : "Audit chain verification failed.");
    } catch (error) {
        showToast(error.message);
    }
});


// REFRESH & INITIALIZATION

$("#refresh-dashboard").addEventListener("click", loadDashboard);
$("#refresh-reports").addEventListener("click", loadReports);

async function initializeApp() {
    updateAdminHeaderState();
    try {
        await apiRequest("/api/health");
        await loadDashboard();
    } catch (error) {
        $("#api-status-pill").classList.add("offline");
        $("#api-status-pill span:last-child").textContent = "API Offline";
        showToast("Unable to connect to the ScamShield API.");
    }
}

initializeApp();
