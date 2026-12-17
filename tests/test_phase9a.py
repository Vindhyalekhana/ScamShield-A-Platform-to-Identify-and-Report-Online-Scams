import sqlite3
from pathlib import Path
import pytest

from backend import database
from backend.services import audit_chain


class TestSqliteReliabilityAndLifecycle:
    def test_connection_closes_on_success_and_exception(self, isolated_db, monkeypatch):
        closed_flags = []
        real_connect = sqlite3.connect

        class TrackedConnection:
            def __init__(self, conn):
                self._conn = conn

            def __getattr__(self, name):
                return getattr(self._conn, name)

            def close(self):
                closed_flags.append(True)
                return self._conn.close()

        monkeypatch.setattr(
            database.sqlite3,
            "connect",
            lambda *args, **kwargs: TrackedConnection(real_connect(*args, **kwargs)),
        )

        # Success path closes connection
        with database.get_connection() as conn:
            conn.execute("SELECT 1").fetchone()
        assert len(closed_flags) == 1

        # Exception path rolls back and closes connection
        with pytest.raises(RuntimeError):
            with database.get_connection() as conn:
                conn.execute("SELECT 1").fetchone()
                raise RuntimeError("boom")
        assert len(closed_flags) == 2

    def test_foreign_keys_wal_and_busy_timeout_configured(self, isolated_db):
        with database.get_connection() as conn:
            fk = conn.execute("PRAGMA foreign_keys").fetchone()[0]
            busy = conn.execute("PRAGMA busy_timeout").fetchone()[0]
            journal = conn.execute("PRAGMA journal_mode").fetchone()[0]

            assert fk == 1
            assert busy == 5000
            assert journal.lower() == "wal"

            # Foreign key enforcement rejects orphan audit row
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute("""
                    INSERT INTO moderation_audit_log (
                        report_id, action, created_at, previous_hash, event_hash, anchor_status
                    )
                    VALUES (999999, 'CONFIRMED', '2026-12-17T00:00:00+00:00', '0', '1', 'PENDING')
                """)

    def test_configurable_db_path_and_in_memory_compatibility(self, tmp_path, monkeypatch):
        custom_db = tmp_path / "nested" / "custom_scamshield.db"
        monkeypatch.setattr(database, "DATABASE_PATH", database.DEFAULT_DATABASE_PATH)
        monkeypatch.setenv("SCAMSHIELD_DB_PATH", str(custom_db))

        assert database.get_database_path() == custom_db
        database.initialize_database()
        assert custom_db.exists()

        # In-memory DB compatibility
        monkeypatch.setenv("SCAMSHIELD_DB_PATH", ":memory:")
        assert database.get_database_path() == ":memory:"
        with database.get_connection() as conn:
            fk = conn.execute("PRAGMA foreign_keys").fetchone()[0]
            assert fk == 1


class TestHttpSecurityHeaders:
    def test_security_headers_present_on_success_and_error_responses(self, client, admin_token):
        responses = [
            client.get("/api/health"),
            client.get("/api/reports/999999"),
            client.post("/api/analyze", json={"input_type": "invalid", "value": ""}),
            client.get("/api/admin/reports"),
        ]
        assert [r.status_code for r in responses] == [200, 404, 422, 401]

        for resp in responses:
            assert resp.headers.get("x-content-type-options") == "nosniff"
            assert resp.headers.get("x-frame-options") == "DENY"
            assert resp.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
            csp = resp.headers.get("content-security-policy", "")
            assert "default-src 'self'" in csp
            assert "https://cdn.jsdelivr.net" in csp
            assert "https://fonts.googleapis.com" in csp
            assert "https://fonts.gstatic.com" in csp
            assert "unsafe-inline" not in csp
            assert "unsafe-eval" not in csp


class TestPublicReportVisibilityPolicy:
    def test_pending_redacted_rejected_hidden_confirmed_visible_and_admin_full_access(
        self, client, admin_token
    ):
        headers = {"X-Admin-Token": admin_token}

        pending = client.post(
            "/api/reports",
            json={
                "input_type": "url",
                "value": "http://pending-secret.example/login",
                "reason": "Pending sensitive reason",
            },
        ).json()["report"]

        confirmed = client.post(
            "/api/reports",
            json={
                "input_type": "url",
                "value": "http://confirmed-public.example/login",
                "reason": "Confirmed phishing portal",
            },
        ).json()["report"]

        rejected = client.post(
            "/api/reports",
            json={
                "input_type": "phone",
                "value": "+919876543210",
                "reason": "Mistaken phone report",
            },
        ).json()["report"]

        client.patch(f"/api/admin/reports/{confirmed['id']}", params={"status": "CONFIRMED"}, headers=headers)
        client.patch(f"/api/admin/reports/{rejected['id']}", params={"status": "REJECTED"}, headers=headers)

        # Anonymous list: sees CONFIRMED (full) + PENDING (redacted), never REJECTED
        pub_list = client.get("/api/reports").json()
        assert pub_list["total"] == 2
        by_id = {r["id"]: r for r in pub_list["reports"]}
        assert rejected["id"] not in by_id
        assert by_id[pending["id"]]["target_value"] is None
        assert by_id[pending["id"]]["reason"] == "Pending moderation review"
        assert by_id[confirmed["id"]]["target_value"] == "http://confirmed-public.example/login"
        assert by_id[confirmed["id"]]["reason"] == "Confirmed phishing portal"

        # Anonymous filter for REJECTED returns empty
        assert client.get("/api/reports", params={"status": "REJECTED"}).json()["total"] == 0

        # Anonymous single GET: PENDING redacted, REJECTED -> 404, CONFIRMED -> full
        pub_pending = client.get(f"/api/reports/{pending['id']}").json()
        assert pub_pending["target_value"] is None
        assert client.get(f"/api/reports/{rejected['id']}").status_code == 404
        assert client.get(f"/api/reports/{confirmed['id']}").json()["target_value"] == "http://confirmed-public.example/login"

        # Admin gets unredacted access via /api/admin/reports and /api/reports/{id}
        admin_list = client.get("/api/admin/reports", headers=headers)
        assert admin_list.status_code == 200
        assert admin_list.json()["total"] == 3
        admin_by_id = {r["id"]: r for r in admin_list.json()["reports"]}
        assert admin_by_id[pending["id"]]["target_value"] == "http://pending-secret.example/login"
        assert admin_by_id[rejected["id"]]["status"] == "REJECTED"
        assert client.get(f"/api/reports/{rejected['id']}", headers=headers).status_code == 200

        # Audit chain integrity remains valid
        events = database.get_moderation_audit_logs_ordered()
        assert audit_chain.verify_audit_chain(events)["valid"] is True


class TestScannerApiAndFrontendContracts:
    def test_scanner_endpoints_return_expected_fields_for_url_phone_message(self, client):
        safe_url = client.post(
            "/api/analyze",
            json={"input_type": "url", "value": "https://example.com"},
        ).json()
        assert safe_url["valid"] is True
        assert safe_url["normalized_url"] == "https://example.com"
        assert safe_url["risk_score"] == 0
        assert safe_url["risk_level"] == "MINIMAL"
        assert safe_url["external_intelligence"]["provider"] == "URLhaus"

        susp_url = client.post(
            "/api/analyze",
            json={"input_type": "url", "value": "http://192.168.1.10/login/verify"},
        ).json()
        assert susp_url["valid"] is True
        assert susp_url["normalized_url"] == "http://192.168.1.10/login/verify"
        assert susp_url["risk_score"] == 50
        assert susp_url["risk_level"] == "MEDIUM"
        assert len(susp_url["indicators"]) == 3
        assert susp_url["score_breakdown"]["total_score"] == 50

        phone = client.post(
            "/api/analyze",
            json={"input_type": "phone", "value": "+919876543210"},
        ).json()
        assert phone["valid"] is True
        assert phone["normalized_number"] == "+919876543210"
        assert phone["risk_score"] is None
        assert phone["risk_level"] == "UNKNOWN"
        assert phone["reputation"] == "UNVERIFIED"

        msg = client.post(
            "/api/analyze",
            json={
                "input_type": "message",
                "value": "Your bank account is suspended. Click here to verify your password immediately.",
            },
        ).json()
        assert msg["valid"] is True
        assert msg["risk_score"] >= 40
        assert msg["risk_level"] in {"MEDIUM", "HIGH"}
        assert len(msg["indicators"]) >= 2

        # Reputation endpoint succeeds for valid URL and phone
        assert client.get("/api/reputation/url", params={"value": "https://example.com"}).status_code == 200
        assert client.get("/api/reputation/phone", params={"value": "+919876543210"}).status_code == 200

    def test_frontend_scanner_elements_and_stale_response_guard_present(self, client):
        html = client.get("/").text
        js = client.get("/js/app.js").text

        for dom_id in [
            "analyze-form",
            "analyze-value",
            "analyze-loading",
            "analyze-error",
            "analysis-result",
            "result-target-box",
            "result-target-value",
            "result-level",
            "result-score",
            "result-indicators",
            "community-rep-box",
            "external-intel-box",
        ]:
            assert f'id="{dom_id}"' in html

        assert "activeAnalyzeRequestId" in js
        assert "renderAnalysisResult" in js
        assert "Promise.allSettled" in js
        assert "localStorage" not in js
        assert "sessionStorage" not in js

    def test_frontend_scanner_sequences_with_node_dom_harness(self):
        import shutil
        import subprocess
        node_bin = shutil.which("node")
        if not node_bin:
            pytest.skip("Node.js not available")

        script = r"""
const fs = require("fs");
const vm = require("vm");
function makeClassList() {
  const set = new Set();
  return {
    add: (...c) => c.forEach((x) => set.add(x)),
    remove: (...c) => c.forEach((x) => set.delete(x)),
    toggle: (c, f) => (f === undefined ? (set.has(c) ? set.delete(c) : set.add(c)) : (f ? set.add(c) : set.delete(c)), set.has(c)),
    contains: (c) => set.has(c),
  };
}
function makeEl(id) {
  return {
    id, value: "", textContent: "", placeholder: "", disabled: false, dataset: {}, attrs: {}, children: [], listeners: {}, className: "",
    classList: makeClassList(),
    setAttribute(k, v) { this.attrs[k] = String(v); },
    addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
    appendChild(c) { this.children.push(c); return c; },
    append(...cs) { this.children.push(...cs); },
    replaceChildren(...cs) { this.children = cs; },
    getContext() { return {}; },
    reset() { this.value = ""; }
  };
}
const byId = {};
const html = fs.readFileSync("frontend/index.html", "utf8");
for (const m of html.matchAll(/id="([^"]+)"/g)) byId[m[1]] = makeEl(m[1]);
byId["input-type"].value = "url";
byId["analysis-result"].classList.add("hidden");
byId["analyze-error"].classList.add("hidden");
byId["analyze-loading"].classList.add("hidden");
const tabs = ["url", "message", "phone"].map((mode) => {
  const t = makeEl("tab-" + mode);
  t.dataset.scanner = mode;
  return t;
});
const doc = {
  querySelector: (s) => (s.startsWith("#") ? (byId[s.slice(1)] || makeEl(s.slice(1))) : makeEl(s)),
  querySelectorAll: (s) => (s === ".scanner-tab" ? tabs : []),
  createElement: () => makeEl("anon"),
};
const responses = {
  "/api/analyze|url|https://a.example": { valid: true, risk_score: 0, risk_level: "MINIMAL", indicators: [], message: "OK", normalized_url: "https://a.example" },
  "/api/analyze|url|http://192.168.1.10/login": { valid: true, risk_score: 45, risk_level: "MEDIUM", indicators: [{ description: "HTTP", score_contribution: 15, signal_source: "local_heuristic" }], message: "Risky", normalized_url: "http://192.168.1.10/login" },
  "/api/analyze|phone|+919876543210": { valid: true, risk_score: null, risk_level: "UNKNOWN", indicators: [], message: "Valid phone", normalized_number: "+919876543210" },
  "/api/analyze|message|URGENT OTP": { valid: true, risk_score: 40, risk_level: "MEDIUM", indicators: [{ description: "Urgency", score_contribution: 15, signal_source: "local_heuristic" }], message: "Suspicious" },
};
const fakeFetch = async (url, opts) => {
  if (url.startsWith("/api/analyze")) {
    const body = JSON.parse(opts.body);
    if (body.value === "FAIL_NET") throw new Error("Network failure");
    const data = responses[`/api/analyze|${body.input_type}|${body.value}`];
    return { ok: true, json: async () => data };
  }
  if (url.startsWith("/api/reputation/")) {
    return { ok: true, json: async () => ({ reputation: "NO_REPORTS_FOUND", total_reports: 0, confirmed_reports: 0, pending_reports: 0, rejected_reports: 0, confidence_score: 0, confidence_level: "NONE" }) };
  }
  return { ok: true, json: async () => ({ status: "healthy", reports: [], total_reports: 0, by_status: { PENDING: 0, CONFIRMED: 0, REJECTED: 0 }, by_type: { url: 0, phone: 0, message: 0 }, by_date: [] }) };
};
const ctx = vm.createContext({ document: doc, window: { confirm: () => true }, fetch: fakeFetch, console, setTimeout, clearTimeout, Node: Object, encodeURIComponent, Array, Object, Promise, Date, Map, Number, String });
vm.runInContext(fs.readFileSync("frontend/js/app.js", "utf8"), ctx);
(async () => {
  async function submit(mode, val) {
    tabs.find((t) => t.dataset.scanner === mode).listeners.click[0]();
    if (!byId["analysis-result"].classList.contains("hidden")) throw new Error("Result should hide on tab switch");
    byId["analyze-value"].value = val;
    await byId["analyze-form"].listeners.submit[0]({ preventDefault() {} });
  }
  await submit("url", "https://a.example");
  if (byId["result-target-value"].textContent !== "https://a.example") throw new Error("URL A mismatch");
  await submit("url", "http://192.168.1.10/login");
  if (byId["result-score"].textContent !== "45/100") throw new Error("URL B score mismatch");
  await submit("phone", "+919876543210");
  if (byId["result-score"].textContent !== "N/A" || byId["result-level"].textContent !== "UNKNOWN") throw new Error("Phone mismatch");
  await submit("message", "URGENT OTP");
  if (byId["result-target-value"].textContent !== "URGENT OTP") throw new Error("Message mismatch");
  await submit("url", "FAIL_NET");
  if (!byId["analysis-result"].classList.contains("hidden")) throw new Error("Result should hide on error");
  if (byId["analyze-error"].classList.contains("hidden")) throw new Error("Error should show");
  byId["analyze-clear"].listeners.click[0]();
  if (byId["analyze-value"].value !== "") throw new Error("Clear failed");
})().catch((e) => { console.error(e); process.exit(1); });
"""
        proc = subprocess.run([node_bin, "-e", script], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, proc.stderr + proc.stdout


class TestDashboardPublicAndAdminData:
    def test_public_statistics_returns_zeros_on_empty_database(self, client):
        stats = client.get("/api/statistics/public")
        assert stats.status_code == 200
        assert stats.json() == {
            "total_reports": 0,
            "by_status": {"PENDING": 0, "CONFIRMED": 0, "REJECTED": 0},
            "by_type": {"url": 0, "phone": 0, "message": 0},
            "by_date": [],
        }

        reports = client.get("/api/reports?limit=100")
        assert reports.status_code == 200
        assert reports.json() == {"total": 0, "reports": []}

    def test_public_statistics_and_blockchain_anchor_counts_with_reports(self, client, admin_token):
        headers = {"X-Admin-Token": admin_token}
        r_url = client.post(
            "/api/reports",
            json={"input_type": "url", "value": "http://dash-url.example", "reason": "Dashboard URL test"},
        ).json()["report"]
        r_phone = client.post(
            "/api/reports",
            json={"input_type": "phone", "value": "+919876543210", "reason": "Dashboard phone test"},
        ).json()["report"]
        client.post(
            "/api/reports",
            json={"input_type": "message", "value": "Share OTP immediately", "reason": "Dashboard msg test"},
        )

        client.patch(f"/api/admin/reports/{r_url['id']}", params={"status": "CONFIRMED"}, headers=headers)
        client.patch(f"/api/admin/reports/{r_phone['id']}", params={"status": "REJECTED"}, headers=headers)

        stats = client.get("/api/statistics/public").json()
        assert stats["total_reports"] == 3
        assert stats["by_status"] == {"PENDING": 1, "CONFIRMED": 1, "REJECTED": 1}
        assert stats["by_type"] == {"url": 1, "phone": 1, "message": 1}

        # Anonymous user cannot access admin audit logs
        assert client.get("/api/admin/audit-logs?limit=100").status_code == 401

        # Authenticated admin sees audit logs with FAILED/PENDING anchor_status (0 ANCHORED)
        events = database.get_moderation_audit_logs_ordered()
        client.post(f"/api/admin/audit-logs/{events[0]['id']}/anchor", headers=headers)
        audit_resp = client.get("/api/admin/audit-logs?limit=100", headers=headers).json()
        assert audit_resp["total"] == 2
        assert sum(1 for e in audit_resp["audit_logs"] if e["anchor_status"] == "ANCHORED") == 0


class TestScanActivityTracking:
    def test_empty_scan_statistics_and_recent_scans(self, client):
        stats = client.get("/api/statistics/scans")
        assert stats.status_code == 200
        assert stats.json() == {
            "total_scans": 0,
            "by_type": {"url": 0, "phone": 0, "message": 0},
            "by_risk_level": {},
            "by_date": [],
        }

        recent = client.get("/api/scans/recent")
        assert recent.status_code == 200
        assert recent.json() == {"total": 0, "scans": []}

    def test_scans_persist_without_raw_input_or_creating_reports(self, client):
        # 1. URL scan
        r_url = client.post(
            "/api/analyze",
            json={"input_type": "url", "value": "http://192.168.1.10/login/verify"},
        )
        assert r_url.status_code == 200

        # 2. Phone scan (nullable risk_score, UNKNOWN)
        r_phone = client.post(
            "/api/analyze",
            json={"input_type": "phone", "value": "+919876543210"},
        )
        assert r_phone.status_code == 200

        # 3. Message scan
        r_msg = client.post(
            "/api/analyze",
            json={"input_type": "message", "value": "URGENT! Share your OTP 999999 immediately"},
        )
        assert r_msg.status_code == 200

        # 4. Repeated scan increments count
        client.post("/api/analyze", json={"input_type": "phone", "value": "+919876543210"})

        # 5. Invalid inputs must not record scans
        assert client.post("/api/analyze", json={"input_type": "phone", "value": "abc123"}).status_code == 200
        assert client.post("/api/analyze", json={"input_type": "url", "value": ""}).status_code == 422

        stats = client.get("/api/statistics/scans").json()
        assert stats["total_scans"] == 4
        assert stats["by_type"] == {"url": 1, "phone": 2, "message": 1}
        assert stats["by_risk_level"] == {"MEDIUM": 2, "UNKNOWN": 2}
        assert len(stats["by_date"]) == 1
        assert stats["by_date"][0]["count"] == 4

        recent_resp = client.get("/api/scans/recent?limit=10")
        assert recent_resp.status_code == 200
        recent = recent_resp.json()
        assert recent["total"] == 4
        # Privacy: no raw URL, phone, or message content in recent scans
        assert "192.168.1.10" not in recent_resp.text
        assert "9876543210" not in recent_resp.text
        assert "URGENT" not in recent_resp.text
        assert all(len(s["content_hash"]) == 64 for s in recent["scans"])
        # Verify scan fingerprint is keyed HMAC-SHA256, not plain unsalted SHA-256
        import hashlib
        plain_phone_sha256 = hashlib.sha256(b"+919876543210").hexdigest()
        phone_scans = [s for s in recent["scans"] if s["input_type"] == "phone"]
        assert all(s["content_hash"] != plain_phone_sha256 for s in phone_scans)
        assert any(s["input_type"] == "phone" and s["risk_score"] is None for s in recent["scans"])

        # Scans must NOT automatically create community reports
        assert client.get("/api/statistics/public").json()["total_reports"] == 0

    def test_scan_activity_migration_preserves_existing_reports(self, tmp_path, monkeypatch):
        legacy_db = tmp_path / "legacy_before_scan_activity.db"
        monkeypatch.setattr(database, "DATABASE_PATH", legacy_db)

        with sqlite3.connect(legacy_db) as conn:
            conn.execute("""
                CREATE TABLE scam_reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    input_type TEXT NOT NULL,
                    target_value TEXT,
                    content_hash TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    created_at TEXT NOT NULL,
                    moderated_at TEXT
                )
            """)
            conn.execute("""
                INSERT INTO scam_reports (input_type, target_value, content_hash, reason, status, created_at)
                VALUES ('url', 'https://preserved.example', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'Preserved report', 'CONFIRMED', '2026-12-01T00:00:00+00:00')
            """)

        database.initialize_database()
        assert database.get_report(1)["target_value"] == "https://preserved.example"
        assert database.get_scan_statistics()["total_scans"] == 0
