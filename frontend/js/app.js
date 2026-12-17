const API = "";

const $ = (selector) => document.querySelector(selector);

let adminToken = null;
let toastTimer = null;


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
        const detail = typeof data.detail === "string"
            ? data.detail
            : "Request failed.";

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

    const titles = {
        dashboard: "Dashboard",
        analyzer: "Threat Analyzer",
        reports: "Community Reports",
        admin: "Admin Panel"
    };

    $("#page-title").textContent = titles[sectionId] || "ScamShield";

    if (sectionId === "dashboard") loadDashboard();
    if (sectionId === "reports") loadReports();
    if (sectionId === "admin" && adminToken) {
        loadAdminReports();
        loadAdminAuditLogs();
    }
}


document.querySelectorAll(".nav-item").forEach(button => {
    button.addEventListener("click", () => navigate(button.dataset.section));
});

document.querySelectorAll("[data-go]").forEach(button => {
    button.addEventListener("click", () => navigate(button.dataset.go));
});


// DASHBOARD

async function loadDashboard() {
    try {
        const [reportsData, statistics] = await Promise.all([
            apiRequest("/api/reports?limit=5"),
            adminToken
                ? apiRequest("/api/admin/statistics", {
                    headers: { "X-Admin-Token": adminToken }
                })
                : Promise.resolve(null)
        ]);

        const reports = reportsData.reports || [];

        if (statistics) {
            $("#stat-total").textContent = statistics.total_reports;
            $("#stat-pending").textContent = statistics.pending_reports;
            $("#stat-confirmed").textContent = statistics.confirmed_reports;
            $("#stat-rejected").textContent = statistics.rejected_reports;
        } else {
            $("#stat-total").textContent = reportsData.total;
            $("#stat-pending").textContent = "—";
            $("#stat-confirmed").textContent = "—";
            $("#stat-rejected").textContent = "—";
        }

        const tbody = $("#dashboard-reports");

        if (!reports.length) {
            showEmpty(tbody, "No reports submitted yet.", 5);
            return;
        }

        const rows = reports.map(report => makeRow([
            `#${report.id}`,
            report.input_type.toUpperCase(),
            report.target_value || "Message (hash protected)",
            makeStatus(report.status),
            formatDate(report.created_at)
        ]));

        tbody.replaceChildren(...rows);

    } catch (error) {
        showToast(error.message);
    }
}


// ANALYZER

$("#analyze-form").addEventListener("submit", async event => {
    event.preventDefault();

    const button = $("#analyze-button");
    const inputType = $("#input-type").value;
    const value = $("#analyze-value").value.trim();

    if (!value) return showToast("Enter content to analyse.");

    button.disabled = true;
    button.textContent = "Analysing...";

    try {
        const result = await apiRequest("/api/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                input_type: inputType,
                value
            })
        });

        const container = $("#analysis-result");
        container.classList.remove("hidden");

        $("#result-level").textContent = result.risk_level;

        $("#result-score").textContent =
            result.risk_score === null
                ? "N/A"
                : `${result.risk_score}/100`;

        $("#result-message").textContent = result.message;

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

                item.textContent = terms.length
                    ? `${description} Matched: ${terms.join(", ")}`
                    : description;

                list.appendChild(item);
            });
        }

        const intelBox = $("#external-intel-box");
        const intel = result.external_intelligence;

        if (intel) {
            intelBox.classList.remove("hidden");

            const intelStatus = $("#intel-status");
            intelStatus.className = `status status-${intel.status}`;
            intelStatus.textContent = intel.status;

            $("#intel-provider").textContent =
                `Provider: ${intel.provider || "URLhaus"}`;

            const statusMessages = {
                FOUND: "Malware-distribution URL match found in URLhaus.",
                NOT_FOUND: "No malware record found in URLhaus.",
                UNAVAILABLE: "URLhaus lookup is currently unavailable. Local heuristic assessment was still completed.",
                NOT_CONFIGURED: "URLhaus API key is not configured on the backend. Local heuristic assessment was still completed."
            };
            $("#intel-message").textContent =
                statusMessages[intel.status] || intel.message || "";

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
        showToast(error.message);
    } finally {
        button.disabled = false;
        button.textContent = "Analyse input";
    }
});


// COMMUNITY REPORTS

$("#report-form").addEventListener("submit", async event => {
    event.preventDefault();

    const inputType = $("#report-type").value;
    const value = $("#report-value").value.trim();
    const reason = $("#report-reason").value.trim();

    try {
        await apiRequest("/api/reports", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                input_type: inputType,
                value,
                reason
            })
        });

        $("#report-form").reset();

        showToast("Report submitted for review.");
        await loadReports();

    } catch (error) {
        showToast(error.message);
    }
});


async function loadReports() {
    try {
        const data = await apiRequest("/api/reports?limit=100");
        const tbody = $("#reports-table");

        if (!data.reports.length) {
            showEmpty(tbody, "No community reports available.", 5);
            return;
        }

        const rows = data.reports.map(report => makeRow([
            `#${report.id}`,
            report.input_type.toUpperCase(),
            report.target_value || "Message (hash protected)",
            report.reason,
            makeStatus(report.status)
        ]));

        tbody.replaceChildren(...rows);

    } catch (error) {
        showToast(error.message);
    }
}


// ADMIN

$("#admin-login-form").addEventListener("submit", async event => {
    event.preventDefault();

    const token = $("#admin-token").value.trim();

    try {
        const statistics = await apiRequest("/api/admin/statistics", {
            headers: { "X-Admin-Token": token }
        });

        adminToken = token;

        $("#admin-login-card").classList.add("hidden");
        $("#admin-dashboard").classList.remove("hidden");

        $("#stat-total").textContent = statistics.total_reports;
        $("#stat-pending").textContent = statistics.pending_reports;
        $("#stat-confirmed").textContent = statistics.confirmed_reports;
        $("#stat-rejected").textContent = statistics.rejected_reports;

        $("#admin-token").value = "";

        showToast("Administrator authenticated.");
        await Promise.all([
            loadAdminReports(),
            loadAdminAuditLogs()
        ]);

    } catch (error) {
        adminToken = null;
        showToast(error.message);
    }
});


async function loadAdminReports() {
    if (!adminToken) return;

    try {
        const data = await apiRequest("/api/reports?limit=100");
        const tbody = $("#admin-reports");

        const pending = data.reports.filter(
            report => report.status === "PENDING"
        );

        if (!pending.length) {
            showEmpty(tbody, "No pending reports to review.", 5);
            return;
        }

        const rows = pending.map(report => {
            const row = document.createElement("tr");

            row.appendChild(makeCell(`#${report.id}`));
            row.appendChild(makeCell(report.input_type.toUpperCase()));
            row.appendChild(makeCell(
                report.target_value || "Message (hash protected)"
            ));
            row.appendChild(makeCell(report.reason));

            const actionCell = document.createElement("td");
            const actions = document.createElement("div");
            actions.className = "admin-actions";

            const confirmButton = document.createElement("button");
            confirmButton.className = "confirm-button";
            confirmButton.textContent = "Confirm";

            confirmButton.addEventListener("click", () => {
                moderateReport(report.id, "CONFIRMED");
            });

            const rejectButton = document.createElement("button");
            rejectButton.className = "reject-button";
            rejectButton.textContent = "Reject";

            rejectButton.addEventListener("click", () => {
                moderateReport(report.id, "REJECTED");
            });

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
                headers: {
                    "X-Admin-Token": adminToken
                }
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


// REFRESH BUTTONS

$("#refresh-dashboard").addEventListener("click", loadDashboard);
$("#refresh-reports").addEventListener("click", loadReports);


// INITIALIZATION

async function initializeApp() {
    try {
        await apiRequest("/api/health");
        await loadDashboard();
    } catch (error) {
        showToast("Unable to connect to the ScamShield API.");
    }
}

initializeApp();
