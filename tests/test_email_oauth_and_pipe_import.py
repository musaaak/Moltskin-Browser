"""Tests for pipe-delimited account import and encrypted Microsoft OAuth2 email OTP binding."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import io
import json
import time
from urllib import error as urlerror

from fastapi.testclient import TestClient
import pytest

from moltskin.services.core import db, email_oauth, main, table_import
from moltskin.services.core import email_otp
from moltskin.services.core.agent_tools import ops_tools
from moltskin.services.core.secret_store import is_encrypted
from moltskin.services.core.security import get_token

FAKE_CID = "9e5f94bc-e8a4-4e73-b8be-63364c29d753"
FAKE_TOKEN = "M.C521_BAY.0.U.MsaArtifacts.-" + ("AbCd1234._!*" * 8)
FAKE_TOKEN_ROTATED = "M.C521_BAY.0.U.MsaArtifacts.-" + ("ZyXw9876._!*" * 8)
FAKE_GOOGLE_TOKEN = "1//0g" + ("aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789" * 2)


class _FakeHTTPResponse:
    def __init__(self, payload: dict):
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self, _n: int = -1) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


@pytest.fixture
def api(data_dir):
    db.init_db()
    with TestClient(
        main.app,
        base_url="http://127.0.0.1:8765",
        headers={"Authorization": f"Bearer {get_token()}"},
        raise_server_exceptions=True,
    ) as client:
        yield client


def test_parse_delimited_text_supports_pipe_and_preserves_quotes_and_csv():
    # Pipe line with a literal double-quote inside the password must NOT merge columns.
    line = f'.demo.1|p"ss@123|demo@hotmail.com|mail"pw|{FAKE_TOKEN}|{FAKE_CID}|backup@example.com'
    rows = table_import.parse_delimited_text(line)
    assert len(rows) == 1
    assert len(rows[0]) == 7
    assert rows[0][1] == 'p"ss@123'
    assert rows[0][3] == 'mail"pw'

    # Quoted CSV containing pipes inside quotes must remain comma-delimited.
    csv_text = 'name,remark\nwin1,"a|b|c|d|e|f"\n'
    csv_rows = table_import.parse_delimited_text(csv_text)
    assert csv_rows == [["name", "remark"], ["win1", "a|b|c|d|e|f"]]

    # Tab-delimited paste stays tab-delimited.
    tsv_text = "win1\tuser1\ta|b|c|d\n"
    tsv_rows = table_import.parse_delimited_text(tsv_text)
    assert tsv_rows == [["win1", "user1", "a|b|c|d"]]


def test_pipe_import_7field_preview_masks_secrets_and_commits_encrypted(api):
    raw = f".demo.chi|TkPass@99|demo.user@hotmail.com|MailPass@88|{FAKE_TOKEN}|{FAKE_CID}|demo.user@fviainboxes.com"

    prev_resp = api.post(
        "/api/v1/import/table/preview",
        json={"pasted_text": raw, "default_platform": "tiktok"},
    )
    assert prev_resp.status_code == 200
    prev = prev_resp.json()["data"]
    assert prev["had_header"] is False
    assert prev["detected_source"]["id"] == "account_oauth_bundle"
    assert prev["mapping"]["account_username"] == 0
    assert prev["mapping"]["account_password"] == 1
    assert prev["mapping"]["email_otp_address"] == 2
    assert prev["mapping"]["email_password"] == 3
    assert prev["mapping"]["email_oauth_refresh_token"] == 4
    assert prev["mapping"]["email_oauth_client_id"] == 5
    assert prev["mapping"]["email_recovery_address"] == 6
    assert prev["summary"]["email_oauth_rows"] == 1

    # No plaintext secrets in preview payload
    prev_dump = json.dumps(prev, ensure_ascii=False)
    for secret in ("TkPass@99", "MailPass@88", FAKE_TOKEN):
        assert secret not in prev_dump
    cols = {c["index"]: c for c in prev["columns"]}
    assert cols[1]["sample"] == "••••••"
    assert cols[3]["sample"] == "••••••"
    assert cols[4]["sample"] == "••••••"

    row = prev["rows"][0]
    assert row["status"] == "ok"
    assert row["name"] == "TikTok · .demo.chi"
    assert row["social_platform"] == "tiktok"
    assert row["has_email_oauth"] is True
    assert row["email_otp_address"] == "demo.user@hotmail.com"

    commit_resp = api.post(
        "/api/v1/import/table/commit",
        json={"pasted_text": raw, "default_platform": "tiktok", "sync_vault": True, "default_modules": ["social"]},
    )
    assert commit_resp.status_code == 200
    committed = commit_resp.json()["data"]
    assert committed["created"] == 1
    assert committed["email_oauth_bound"] == 1
    pid = committed["created_profiles"][0]["id"]

    # Stored encrypted in DB
    with db.session() as conn:
        db_row = conn.execute("SELECT email_otp_address, email_oauth_enc FROM profiles WHERE id=?", (pid,)).fetchone()
        assert db_row["email_otp_address"] == "demo.user@hotmail.com"
        assert is_encrypted(db_row["email_oauth_enc"])
        assert FAKE_TOKEN not in db_row["email_oauth_enc"]
        assert "MailPass@88" not in db_row["email_oauth_enc"]

    # Serialized profile exposes flags, never secrets
    prof = api.get(f"/api/v1/profiles/{pid}").json()["data"]
    assert prof["has_email_oauth"] is True
    assert prof["has_email_otp"] is True
    assert prof["email_otp_address"] == "demo.user@hotmail.com"
    assert "email_oauth_enc" not in prof
    prof_dump = json.dumps(prof, ensure_ascii=False)
    assert FAKE_TOKEN not in prof_dump
    assert "MailPass@88" not in prof_dump

    # Vault has both social + outlook logins, never refresh token in plaintext notes
    vault_items = api.get(f"/api/v1/vault?profile_id={pid}").json()["data"]
    assert len(vault_items) == 2
    assert {v["platform"] for v in vault_items} == {"tiktok", "outlook"}
    assert all(FAKE_TOKEN not in (v.get("notes") or "") for v in vault_items)


@pytest.mark.parametrize(
    ("raw", "expected_user", "expected_mail", "expected_proxy", "expected_name"),
    [
        (f"u6|p6|u6@hotmail.com|mp6|{FAKE_TOKEN}|{FAKE_CID}", "u6", "u6@hotmail.com", False, "u6"),
        (f"u5|p5|u5@outlook.com|{FAKE_TOKEN}|{FAKE_CID}", "u5", "u5@outlook.com", False, "u5"),
        (f"solo@hotmail.com|mp4|{FAKE_TOKEN}|{FAKE_CID}", "", "solo@hotmail.com", False, "solo@hotmail.com"),
        (
            f"u8|p8|u8@hotmail.com|mp8|{FAKE_TOKEN}|{FAKE_CID}|rec@example.com|socks5://pu:pp@1.2.3.4:1080",
            "u8",
            "u8@hotmail.com",
            True,
            "u8",
        ),
    ],
)
def test_pipe_import_variants_4_to_8_fields(api, raw, expected_user, expected_mail, expected_proxy, expected_name):
    prev = api.post("/api/v1/import/table/preview", json={"pasted_text": raw}).json()["data"]
    row = prev["rows"][0]
    assert row["status"] == "ok", row["errors"]
    assert row["has_email_oauth"] is True
    assert row["account_username"] == expected_user
    assert row["email_otp_address"] == expected_mail
    assert row["name"] == expected_name
    assert bool(row["proxy_summary"]) is expected_proxy


def test_pipe_import_validation_errors_and_no_token_warning(api):
    # Missing client_id
    bad = api.post(
        "/api/v1/import/table/preview",
        json={"pasted_text": f"u1|p1|u1@hotmail.com|mp1|{FAKE_TOKEN}"},
    ).json()["data"]
    assert bad["rows"][0]["status"] == "error"
    assert any("Client ID" in e for e in bad["rows"][0]["errors"])

    # Google refresh token explicitly rejected with clear message
    goog = api.post(
        "/api/v1/import/table/preview",
        json={
            "pasted_text": f"u1|p1|u1@gmail.com|mp1|{FAKE_GOOGLE_TOKEN}|{FAKE_CID}",
            "mapping": {
                "account_username": 0,
                "account_password": 1,
                "email_otp_address": 2,
                "email_password": 3,
                "email_oauth_refresh_token": 4,
                "email_oauth_client_id": 5,
            },
        },
    ).json()["data"]
    assert goog["rows"][0]["status"] == "error"
    assert any("微软" in e for e in goog["rows"][0]["errors"])

    # 4-field without OAuth2 token warns but commits mailbox password to vault
    no_tok = api.post(
        "/api/v1/import/table/preview",
        json={
            "pasted_text": "u2|p2|u2@hotmail.com|mp2",
            "mapping": {"account_username": 0, "account_password": 1, "email_otp_address": 2, "email_password": 3},
        },
    ).json()["data"]
    assert no_tok["rows"][0]["status"] == "warning"
    assert no_tok["rows"][0]["has_email_oauth"] is False


def test_email_oauth_crud_test_rotation_and_otp_read(api, monkeypatch):
    prof = api.post("/api/v1/profiles", json={"name": "TikTok · OAuth测试", "social_platform": "tiktok"}).json()["data"]
    pid = prof["id"]

    # Initially unbound
    meta0 = api.get(f"/api/v1/profiles/{pid}/email-oauth").json()["data"]
    assert meta0["bound"] is False

    # Save via raw_line
    saved = api.put(
        f"/api/v1/profiles/{pid}/email-oauth",
        json={"raw_line": f"u|p|acct@hotmail.com|MailPw!|{FAKE_TOKEN}|{FAKE_CID}|rec1@example.com"},
    )
    assert saved.status_code == 200
    assert saved.json()["data"]["has_email_oauth"] is True

    # Masked GET returns no plaintext secrets
    meta1 = api.get(f"/api/v1/profiles/{pid}/email-oauth").json()["data"]
    assert meta1["bound"] is True
    assert meta1["email"] == "acct@hotmail.com"
    assert meta1["recovery_email"] == "rec1@example.com"
    assert meta1["has_refresh_token"] is True
    assert meta1["has_email_password"] is True
    assert "refresh_token" not in meta1
    assert "email_password" not in meta1

    # Partial update preserves existing refresh_token & email_password
    api.put(
        f"/api/v1/profiles/{pid}/email-oauth",
        json={"recovery_email": "rec2@example.com", "refresh_token": "", "email_password": ""},
    )
    cfg = email_oauth.load_profile_oauth(pid)
    assert cfg is not None
    assert cfg["recovery_email"] == "rec2@example.com"
    assert cfg["refresh_token"] == FAKE_TOKEN
    assert cfg["email_password"] == "MailPw!"

    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    old_iso = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat().replace("+00:00", "Z")
    calls: list[str] = []

    def fake_urlopen(req, timeout=10.0):
        calls.append(req.full_url)
        if "oauth2/v2.0/token" in req.full_url:
            return _FakeHTTPResponse({"access_token": "tok_access_1", "refresh_token": FAKE_TOKEN_ROTATED})
        if "graph.microsoft.com/v1.0/me/messages" in req.full_url:
            return _FakeHTTPResponse(
                {
                    "value": [
                        {
                            "id": "m1",
                            "subject": "Amazon security code is 111222",
                            "bodyPreview": "Your code is 111222",
                            "body": {"contentType": "text", "content": "Your code is 111222"},
                            "isRead": False,
                            "receivedDateTime": now_iso,
                            "from": {"emailAddress": {"address": "auto-confirm@amazon.com"}},
                        },
                        {
                            "id": "m2",
                            "subject": "Verify your identity",
                            "bodyPreview": "Please enter the verification code below.",
                            "body": {
                                "contentType": "html",
                                "content": "<html><body><p>Your verification code is <b>492817</b>.</p></body></html>",
                            },
                            "isRead": False,
                            "receivedDateTime": now_iso,
                            "from": {"emailAddress": {"address": "noreply@account.tiktok.com"}},
                        },
                        {
                            "id": "m3",
                            "subject": "Old code",
                            "bodyPreview": "code 999888",
                            "body": {"contentType": "text", "content": "code 999888"},
                            "isRead": True,
                            "receivedDateTime": old_iso,
                            "from": {"emailAddress": {"address": "noreply@account.tiktok.com"}},
                        },
                    ]
                }
            )
        raise AssertionError(f"Unexpected URL: {req.full_url}")

    monkeypatch.setattr(email_oauth.urlrequest, "urlopen", fake_urlopen)

    # Test connection persists rotated token
    test_res = api.post(f"/api/v1/profiles/{pid}/email-oauth/test", json={})
    assert test_res.status_code == 200
    tdata = test_res.json()["data"]
    assert tdata["ok"] is True
    assert tdata["checked_messages"] == 3
    assert tdata["rotated_token"] is True
    assert email_oauth.load_profile_oauth(pid)["refresh_token"] == FAKE_TOKEN_ROTATED

    # OTP autofill endpoint picks TikTok code (matching sender domain) without launching a window
    otp_res = api.post(f"/api/v1/profiles/{pid}/autofill-email-otp", json={"timeout_sec": 2, "fill": False})
    assert otp_res.status_code == 200
    odata = otp_res.json()["data"]
    assert odata["source"] == "oauth2"
    assert odata["code"] == "492817"
    assert odata["woke_email_window"] is False
    assert odata["email_address"] == "acct@hotmail.com"

    # Built-in agent tool works with matching kwargs (regression for wait_sec/fill_target mismatch)
    agent_res = ops_tools._tool_read_verification_code({"profile_id": pid, "channel": "auto", "auto_fill": False})
    assert agent_res["result"]["code"] == "492817"

    # Upstream invalid_grant maps to 502 and never leaks the refresh token
    def fake_urlopen_fail(req, timeout=10.0):
        body = json.dumps({"error": "invalid_grant", "error_description": f"bad token {FAKE_TOKEN_ROTATED}"}).encode()
        raise urlerror.HTTPError(req.full_url, 400, "Bad Request", {}, io.BytesIO(body))

    monkeypatch.setattr(email_oauth.urlrequest, "urlopen", fake_urlopen_fail)
    fail_res = api.post(f"/api/v1/profiles/{pid}/email-oauth/test", json={})
    assert fail_res.status_code == 502
    assert fail_res.json()["error"]["code"] == "EMAIL_OAUTH_ERROR"
    assert FAKE_TOKEN_ROTATED not in fail_res.text

    # Delete unbinds cleanly
    del_res = api.delete(f"/api/v1/profiles/{pid}/email-oauth")
    assert del_res.status_code == 200
    assert del_res.json()["data"]["has_email_oauth"] is False
    assert del_res.json()["data"]["email_otp_address"] == ""


def test_email_oauth_max_age_guard_and_recycle_restore(api, monkeypatch):
    prof = api.post("/api/v1/profiles", json={"name": "TikTok · 回收测试", "social_platform": "tiktok"}).json()["data"]
    pid = prof["id"]
    api.put(
        f"/api/v1/profiles/{pid}/email-oauth",
        json={"raw_line": f"u|p|keep@hotmail.com|KeepPw!|{FAKE_TOKEN}|{FAKE_CID}|rec@example.com"},
    )

    # Stale 3-hour-old message is filtered out by max_age_sec=900
    old_iso = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat().replace("+00:00", "Z")

    def fake_urlopen_old(req, timeout=10.0):
        if "oauth2/v2.0/token" in req.full_url:
            return _FakeHTTPResponse({"access_token": "tok_old"})
        return _FakeHTTPResponse(
            {
                "value": [
                    {
                        "id": "old1",
                        "subject": "TikTok code 555666",
                        "bodyPreview": "Your verification code is 555666",
                        "body": {"contentType": "text", "content": "555666"},
                        "isRead": False,
                        "receivedDateTime": old_iso,
                        "from": {"emailAddress": {"address": "noreply@account.tiktok.com"}},
                    }
                ]
            }
        )

    monkeypatch.setattr(email_oauth.urlrequest, "urlopen", fake_urlopen_old)
    stale = api.post(
        f"/api/v1/profiles/{pid}/autofill-email-otp",
        json={"timeout_sec": 0.01, "max_age_sec": 900, "fill": False},
    )
    assert stale.status_code == 404
    assert stale.json()["error"]["code"] == "EMAIL_OTP_NOT_FOUND"

    # Trash and restore preserves encrypted OAuth2 binding
    trash_resp = api.post(f"/api/v1/profiles/{pid}/trash")
    assert trash_resp.status_code == 200
    restore_resp = api.post(f"/api/v1/trash/profiles/{pid}/restore")
    assert restore_resp.status_code == 200
    restored = api.get(f"/api/v1/profiles/{pid}").json()["data"]
    assert restored["has_email_oauth"] is True
    assert restored["email_otp_address"] == "keep@hotmail.com"
    assert email_oauth.load_profile_oauth(pid)["refresh_token"] == FAKE_TOKEN


def test_db_migration_adds_email_oauth_columns_with_backup(data_dir):
    import sqlite3

    from moltskin.services.core import config

    db.init_db()
    db_path = config.DB_PATH
    with sqlite3.connect(db_path) as conn:
        conn.execute("ALTER TABLE profiles DROP COLUMN email_oauth_enc")
        conn.execute("ALTER TABLE profiles DROP COLUMN email_otp_address")
        conn.execute("DELETE FROM settings WHERE key = ?", (db._SCHEMA_SIGNATURE_KEY,))
        conn.commit()
    db._expected_schema_columns.cache_clear()
    assert db._inspect_db_state(db_path) == "needs_migration"
    before_backups = len(db.list_pre_migrate_backups(db_path, verify=False))
    db.init_db()
    assert len(db.list_pre_migrate_backups(db_path, verify=False)) >= before_backups + 1
    with sqlite3.connect(db_path) as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(profiles)")}
    assert {"email_otp_address", "email_oauth_enc"}.issubset(cols)


@pytest.mark.parametrize(
    ("subject", "expected"),
    [
        ("384920 là mã TikTok của bạn", "384920"),
        ("918273 is your TikTok verification code", "918273"),
        ("456789 adalah kode verifikasi TikTok Anda", "456789"),
        ("654321 es tu código de TikTok", "654321"),
        ("TikTok 認証コード: 741852", "741852"),
        ("TikTok 인증 코드 852963", "852963"),
        ("519283 is your 6-digit code", "519283"),
    ],
)
def test_extract_otp_supports_multilingual_subjects(subject, expected):
    from moltskin.services.core import email_otp

    hit = email_otp.extract_otp_from_mail_items(
        [{"subject": subject, "snippet": "", "unread": True}],
        domain_hints=("tiktok",),
    )
    assert hit is not None
    assert hit["code"] == expected


def test_stripped_asterisk_ms_token_warns_in_preview_and_error(api, monkeypatch):
    stripped = "M.C521_BAY.0.U.MsaArtifacts.-" + ("AbCd1234EfGh5678._!-" * 15)
    assert "*" not in stripped and len(stripped) >= 200
    prev = api.post(
        "/api/v1/import/table/preview",
        json={"pasted_text": f"u1|p1|u1@hotmail.com|mp1|{stripped}|{FAKE_CID}"},
    ).json()["data"]
    assert any("星号" in w or "*" in w for w in prev["rows"][0]["warnings"])

    prof = api.post("/api/v1/profiles", json={"name": "StripTest", "social_platform": "tiktok"}).json()["data"]
    pid = prof["id"]
    api.put(
        f"/api/v1/profiles/{pid}/email-oauth",
        json={"email": "u1@hotmail.com", "client_id": FAKE_CID, "refresh_token": stripped},
    )

    def fake_fail(req, timeout=10.0):
        body = json.dumps({"error": "invalid_grant", "error_codes": [70000]}).encode()
        raise urlerror.HTTPError(req.full_url, 400, "Bad Request", {}, io.BytesIO(body))

    monkeypatch.setattr(email_oauth.urlrequest, "urlopen", fake_fail)
    res = api.post(f"/api/v1/profiles/{pid}/email-oauth/test", json={})
    assert res.status_code == 502
    assert "*" in res.json()["error"]["message"]
    assert "OAuth2 直连" in res.json()["error"]["message"]


def test_parse_iso_ts_edge_cases():
    # Valid ISO timestamps
    assert email_oauth._parse_iso_ts("2024-01-15T10:30:00Z") is not None
    assert email_oauth._parse_iso_ts("2024-01-15T10:30:00+00:00") is not None
    assert email_oauth._parse_iso_ts("2024-01-15T10:30:00-05:00") is not None
    # Naive datetime (no tzinfo) treated as UTC
    naive_ts = email_oauth._parse_iso_ts("2024-01-15T10:30:00")
    assert naive_ts is not None
    # Invalid/empty/non-string inputs return None
    assert email_oauth._parse_iso_ts("") is None
    assert email_oauth._parse_iso_ts("not-a-date") is None
    assert email_oauth._parse_iso_ts(None) is None
    assert email_oauth._parse_iso_ts(12345) is None
    assert email_oauth._parse_iso_ts([]) is None
    assert email_oauth._parse_iso_ts({}) is None


def test_is_mail_item_within_cutoff_rejects_invalid():
    now = time.time()
    cutoff = now - 900  # 15 minutes ago

    # None received_ts
    assert email_otp._is_mail_item_within_cutoff({"received_ts": None}, cutoff) is False
    # Missing received_ts key
    assert email_otp._is_mail_item_within_cutoff({}, cutoff) is False
    # Bool received_ts
    assert email_otp._is_mail_item_within_cutoff({"received_ts": True}, cutoff) is False
    assert email_otp._is_mail_item_within_cutoff({"received_ts": False}, cutoff) is False
    # Non-numeric string
    assert email_otp._is_mail_item_within_cutoff({"received_ts": "not-a-number"}, cutoff) is False
    # NaN
    assert email_otp._is_mail_item_within_cutoff({"received_ts": float("nan")}, cutoff) is False
    # Infinity
    assert email_otp._is_mail_item_within_cutoff({"received_ts": float("inf")}, cutoff) is False
    assert email_otp._is_mail_item_within_cutoff({"received_ts": float("-inf")}, cutoff) is False
    # Stale timestamp (older than cutoff)
    stale_ts = cutoff - 100
    assert email_otp._is_mail_item_within_cutoff({"received_ts": stale_ts}, cutoff) is False
    # Valid recent timestamp (within cutoff)
    recent_ts = now - 100
    assert email_otp._is_mail_item_within_cutoff({"received_ts": recent_ts}, cutoff) is True
    # Valid timestamp exactly at cutoff
    assert email_otp._is_mail_item_within_cutoff({"received_ts": cutoff}, cutoff) is True


def test_autofill_via_oauth_rejects_unparseable_timestamps(api, monkeypatch):
    prof = api.post("/api/v1/profiles", json={"name": "OAuthTimestampTest", "social_platform": "tiktok"}).json()["data"]
    pid = prof["id"]
    api.put(
        f"/api/v1/profiles/{pid}/email-oauth",
        json={"raw_line": f"u|p|ts@hotmail.com|MailPw!|{FAKE_TOKEN}|{FAKE_CID}|rec@example.com"},
    )

    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    old_iso = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat().replace("+00:00", "Z")
    calls: list[str] = []

    def fake_urlopen(req, timeout=10.0):
        calls.append(req.full_url)
        if "oauth2/v2.0/token" in req.full_url:
            return _FakeHTTPResponse({"access_token": "tok_ts", "refresh_token": FAKE_TOKEN_ROTATED})
        if "graph.microsoft.com/v1.0/me/messages" in req.full_url:
            return _FakeHTTPResponse(
                {
                    "value": [
                        {
                            "id": "m1",
                            "subject": "TikTok code 111222",
                            "bodyPreview": "Your code is 111222",
                            "body": {"contentType": "text", "content": "111222"},
                            "isRead": False,
                            "receivedDateTime": now_iso,
                            "from": {"emailAddress": {"address": "noreply@account.tiktok.com"}},
                        },
                        {
                            "id": "m2",
                            "subject": "TikTok code 333444",
                            "bodyPreview": "Your code is 333444",
                            "body": {"contentType": "text", "content": "333444"},
                            "isRead": False,
                            "receivedDateTime": "",  # Empty timestamp -> received_ts=None
                            "from": {"emailAddress": {"address": "noreply@account.tiktok.com"}},
                        },
                        {
                            "id": "m3",
                            "subject": "TikTok code 555666",
                            "bodyPreview": "Your code is 555666",
                            "body": {"contentType": "text", "content": "555666"},
                            "isRead": False,
                            "receivedDateTime": "invalid-timestamp",  # Unparseable
                            "from": {"emailAddress": {"address": "noreply@account.tiktok.com"}},
                        },
                        {
                            "id": "m4",
                            "subject": "Old code 777888",
                            "bodyPreview": "code 777888",
                            "body": {"contentType": "text", "content": "777888"},
                            "isRead": True,
                            "receivedDateTime": old_iso,
                            "from": {"emailAddress": {"address": "noreply@account.tiktok.com"}},
                        },
                    ]
                }
            )
        raise AssertionError(f"Unexpected URL: {req.full_url}")

    monkeypatch.setattr(email_oauth.urlrequest, "urlopen", fake_urlopen)

    # With max_age_sec=900 (15 min), only the recent message (m1) should be considered
    # m2 and m3 have unparseable/missing timestamps and should be rejected (fail CLOSED)
    # m4 is stale (3 hours old) and should be filtered out
    otp_res = api.post(
        f"/api/v1/profiles/{pid}/autofill-email-otp",
        json={"timeout_sec": 2, "max_age_sec": 900, "fill": False},
    )
    assert otp_res.status_code == 200
    odata = otp_res.json()["data"]
    assert odata["source"] == "oauth2"
    assert odata["code"] == "111222"  # Only the valid recent OTP is selected


def test_autofill_via_oauth_raises_when_all_timestamps_invalid(api, monkeypatch):
    prof = api.post("/api/v1/profiles", json={"name": "OAuthAllInvalid", "social_platform": "tiktok"}).json()["data"]
    pid = prof["id"]
    api.put(
        f"/api/v1/profiles/{pid}/email-oauth",
        json={"raw_line": f"u|p|invalid@hotmail.com|MailPw!|{FAKE_TOKEN}|{FAKE_CID}|rec@example.com"},
    )

    def fake_urlopen(req, timeout=10.0):
        if "oauth2/v2.0/token" in req.full_url:
            return _FakeHTTPResponse({"access_token": "tok_all_invalid", "refresh_token": FAKE_TOKEN_ROTATED})
        if "graph.microsoft.com/v1.0/me/messages" in req.full_url:
            return _FakeHTTPResponse(
                {
                    "value": [
                        {
                            "id": "m1",
                            "subject": "TikTok code 111222",
                            "bodyPreview": "Your code is 111222",
                            "body": {"contentType": "text", "content": "111222"},
                            "isRead": False,
                            "receivedDateTime": "",  # Empty
                            "from": {"emailAddress": {"address": "noreply@account.tiktok.com"}},
                        },
                        {
                            "id": "m2",
                            "subject": "TikTok code 333444",
                            "bodyPreview": "Your code is 333444",
                            "body": {"contentType": "text", "content": "333444"},
                            "isRead": False,
                            "receivedDateTime": "not-a-date",  # Invalid
                            "from": {"emailAddress": {"address": "noreply@account.tiktok.com"}},
                        },
                    ]
                }
            )
        raise AssertionError(f"Unexpected URL: {req.full_url}")

    monkeypatch.setattr(email_oauth.urlrequest, "urlopen", fake_urlopen)

    # All messages have invalid timestamps, so with max_age_sec=900, none should pass the filter
    # This should raise LookupError / 404
    otp_res = api.post(
        f"/api/v1/profiles/{pid}/autofill-email-otp",
        json={"timeout_sec": 0.5, "max_age_sec": 900, "fill": False},
    )
    assert otp_res.status_code == 404
    assert otp_res.json()["error"]["code"] == "EMAIL_OTP_NOT_FOUND"
