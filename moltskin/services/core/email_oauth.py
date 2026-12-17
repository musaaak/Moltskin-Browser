"""Encrypted OAuth2 mailbox binding & Microsoft Graph inbox reader for OTP autofill.

Allows a profile to bind an Outlook/Hotmail (or Microsoft 365) mailbox directly via an
OAuth2 refresh token + client ID — no second Chromium webmail window required.
Secrets (`refresh_token`, `email_password`) are stored exclusively inside a single
Fernet-encrypted JSON blob (`profiles.email_oauth_enc`) and are never returned to
callers in plaintext.
"""

from __future__ import annotations

from datetime import datetime, timezone
import html
import json
import re
import sqlite3
import threading
from typing import Any
from urllib import error as urlerror, parse as urlparse, request as urlrequest

from . import db, secret_store

PROVIDER_MICROSOFT_GRAPH = "microsoft_graph"
SUPPORTED_PROVIDERS = frozenset({PROVIDER_MICROSOFT_GRAPH})

DEFAULT_SCOPE = "https://graph.microsoft.com/Mail.Read offline_access"
FALLBACK_SCOPE = "https://graph.microsoft.com/Mail.Read"
TOKEN_URL_TEMPLATE = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
GRAPH_MESSAGES_URL = (
    "https://graph.microsoft.com/v1.0/me/messages"
    "?$top={top}&$orderby=receivedDateTime%20desc"
    "&$select=id,subject,bodyPreview,body,isRead,receivedDateTime,from"
)

EMAIL_LIKE_RE = re.compile(r"^[^@\s|]+@[^@\s|]+\.[^@\s|]+$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
# Microsoft MSA/OAuth2 refresh tokens (e.g. M.C521_BAY.0.U.MsaArtifacts.-... or M.R3_BAY.-...)
MS_REFRESH_TOKEN_RE = re.compile(r"^M\.[A-Za-z0-9_]+\.[A-Za-z0-9._!*~+/=-]{50,}$")
GOOGLE_REFRESH_TOKEN_RE = re.compile(r"^1//[A-Za-z0-9_-]{40,}$")
TENANT_RE = re.compile(
    r"^(?:consumers|common|organizations|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$",
    re.I,
)
_MS_PERSONAL_PREFIXES = ("hotmail.", "outlook.", "live.", "msn.")
_STRIP_SCRIPT_STYLE_RE = re.compile(r"<(script|style)\b[^>]*>[\s\S]*?</\1>", re.I)
_STRIP_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_LOCKS_GUARD = threading.Lock()
_PROFILE_LOCKS: dict[str, threading.Lock] = {}


def profile_lock(profile_id: str) -> threading.Lock:
    key = str(profile_id or "")
    with _LOCKS_GUARD:
        lock = _PROFILE_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _PROFILE_LOCKS[key] = lock
        return lock


def looks_like_stripped_ms_token(value: str) -> bool:
    """Detect long Microsoft MSA refresh tokens missing `*` (often eaten by Markdown/rich-text copy)."""
    s = (value or "").strip()
    return len(s) >= 200 and s.startswith(("M.C", "M.R")) and "*" not in s


class EmailOAuthError(RuntimeError):
    """Raised when exchanging an OAuth2 token or fetching messages fails upstream."""


def looks_like_ms_refresh_token(value: str) -> bool:
    s = (value or "").strip()
    return 60 <= len(s) <= 4096 and bool(MS_REFRESH_TOKEN_RE.match(s))


def looks_like_uuid(value: str) -> bool:
    return bool(UUID_RE.match((value or "").strip()))


def looks_like_email(value: str) -> bool:
    return bool(EMAIL_LIKE_RE.match((value or "").strip()))


def is_ms_personal_email(email: str) -> bool:
    s = (email or "").strip().lower()
    if "@" not in s:
        return True
    domain = s.rsplit("@", 1)[1]
    return any(domain.startswith(prefix) for prefix in _MS_PERSONAL_PREFIXES)


def default_tenant_for_email(email: str) -> str:
    return "consumers" if is_ms_personal_email(email) else "common"


def strip_html(raw: str) -> str:
    if not raw:
        return ""
    cleaned = _STRIP_SCRIPT_STYLE_RE.sub(" ", raw)
    cleaned = _STRIP_TAG_RE.sub(" ", cleaned)
    cleaned = html.unescape(cleaned)
    return _WS_RE.sub(" ", cleaned).strip()


def infer_email_vault_meta(email: str) -> tuple[str, str]:
    """Return (platform_key, site_url) for syncing a mailbox password into the vault."""
    domain = (email or "").strip().lower().rsplit("@", 1)[-1]
    if any(domain.startswith(p) for p in _MS_PERSONAL_PREFIXES):
        return "outlook", "https://outlook.live.com/mail/"
    if domain in ("gmail.com", "googlemail.com"):
        return "gmail", "https://mail.google.com/"
    if domain.startswith("yahoo.") or domain == "myyahoo.com":
        return "yahoo", "https://mail.yahoo.com/"
    if domain in ("proton.me", "protonmail.com"):
        return "proton", "https://mail.proton.me/"
    return "email", ""


def infer_pipe_oauth_columns(sample_rows: list[list[str]], col_count: int) -> dict[str, int] | None:
    """Detect column indices for a headerless OAuth2 email bundle row (4–8+ columns).

    Supports common layouts such as:
    - 7-field: user | pass | email | email_pass | refresh_token | client_id | recovery_email
    - 6-field: user | pass | email | email_pass | refresh_token | client_id
    - 5-field: user | pass | email | refresh_token | client_id
    - 4-field: email | email_pass | refresh_token | client_id
    - plus optional trailing proxy column handled by the caller.
    """
    if not sample_rows or col_count < 3:
        return None
    col_vals = [[r[i].strip() for r in sample_rows if i < len(r) and r[i].strip()] for i in range(col_count)]

    tok_idx = next(
        (i for i, vals in enumerate(col_vals) if vals and all(looks_like_ms_refresh_token(v) for v in vals)),
        None,
    )
    if tok_idx is None:
        return None

    result: dict[str, int] = {"email_oauth_refresh_token": tok_idx}
    used = {tok_idx}

    cid_idx = next(
        (i for i, vals in enumerate(col_vals) if i not in used and vals and all(looks_like_uuid(v) for v in vals)),
        None,
    )
    if cid_idx is not None:
        result["email_oauth_client_id"] = cid_idx
        used.add(cid_idx)

    email_cols = [i for i, vals in enumerate(col_vals) if i not in used and vals and all(looks_like_email(v) for v in vals)]
    primary_email_idx: int | None = None
    if email_cols:
        before_tok = [i for i in email_cols if i < tok_idx]
        if before_tok:
            ms_before = [i for i in before_tok if is_ms_personal_email(col_vals[i][0])]
            primary_email_idx = ms_before[-1] if ms_before else before_tok[-1]
        else:
            ms_any = [i for i in email_cols if is_ms_personal_email(col_vals[i][0])]
            primary_email_idx = ms_any[0] if ms_any else email_cols[0]
        result["email_otp_address"] = primary_email_idx
        used.add(primary_email_idx)

        recovery_candidates = [i for i in email_cols if i not in used and i > tok_idx]
        if recovery_candidates:
            result["email_recovery_address"] = recovery_candidates[0]
            used.add(recovery_candidates[0])

    if primary_email_idx is not None:
        between = [i for i in range(primary_email_idx + 1, tok_idx) if i not in used]
        if between:
            result["email_password"] = between[0]
            used.add(between[0])
        before_email = [i for i in range(0, primary_email_idx) if i not in used]
        if len(before_email) >= 2:
            result["account_username"] = before_email[0]
            result["account_password"] = before_email[1]
        elif len(before_email) == 1:
            result["account_username"] = before_email[0]
    else:
        before_tok_other = [i for i in range(0, tok_idx) if i not in used]
        if len(before_tok_other) >= 3:
            result["account_username"] = before_tok_other[0]
            result["account_password"] = before_tok_other[1]
            result["email_password"] = before_tok_other[2]
        elif len(before_tok_other) == 1:
            result["email_password"] = before_tok_other[0]

    return result


def parse_pipe_oauth_line(raw_line: str) -> dict[str, str]:
    """Parse a single `|`-delimited account or mailbox string into OAuth2 mailbox fields."""
    line = next((ln.strip() for ln in (raw_line or "").splitlines() if ln.strip()), "")
    if not line or "|" not in line:
        raise ValueError("请粘贴使用竖线「|」分隔的账号/邮箱串")
    parts = [p.strip() for p in line.split("|")]
    inferred = infer_pipe_oauth_columns([parts], len(parts))
    if not inferred:
        raise ValueError("未在文本中识别到有效的微软 OAuth2 Refresh Token（通常以 M. 开头）")
    out: dict[str, str] = {}
    key_map = {
        "email_otp_address": "email",
        "email_password": "email_password",
        "email_oauth_refresh_token": "refresh_token",
        "email_oauth_client_id": "client_id",
        "email_recovery_address": "recovery_email",
    }
    for src_key, dst_key in key_map.items():
        idx = inferred.get(src_key)
        if idx is not None and idx < len(parts):
            out[dst_key] = parts[idx]
    return out


def normalize_config(
    payload: dict[str, Any],
    *,
    existing: dict[str, str] | None = None,
) -> dict[str, str]:
    """Validate and normalize an OAuth2 mailbox binding payload.

    When `existing` is provided, blank `refresh_token` / `email_password` keep their
    previously stored values so users can edit metadata without re-pasting secrets.
    """
    prev = existing or {}
    raw_line = str(payload.get("raw_line") or "").strip()
    merged = dict(payload)
    if raw_line:
        parsed = parse_pipe_oauth_line(raw_line)
        for k, v in parsed.items():
            if not str(merged.get(k) or "").strip():
                merged[k] = v

    provider = str(merged.get("provider") or prev.get("provider") or PROVIDER_MICROSOFT_GRAPH).strip().lower()
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError("当前仅支持微软 Outlook/Hotmail OAuth2（microsoft_graph）")

    email = str(merged.get("email") if "email" in merged else prev.get("email", "")).strip()
    if email and not looks_like_email(email):
        raise ValueError(f"接码邮箱地址格式无效：{email}")
    if len(email) > 200:
        raise ValueError("接码邮箱地址过长")

    recovery_email = str(
        merged.get("recovery_email") if "recovery_email" in merged else prev.get("recovery_email", "")
    ).strip()
    if recovery_email and not looks_like_email(recovery_email):
        raise ValueError(f"备用邮箱地址格式无效：{recovery_email}")
    if len(recovery_email) > 200:
        raise ValueError("备用邮箱地址过长")

    client_id = str(merged.get("client_id") if "client_id" in merged else prev.get("client_id", "")).strip()
    if not client_id:
        raise ValueError("请填写 OAuth2 Client ID")
    if len(client_id) > 128 or any(ch.isspace() for ch in client_id):
        raise ValueError("OAuth2 Client ID 格式无效")

    refresh_token = str(merged.get("refresh_token") or "").strip() or str(prev.get("refresh_token") or "").strip()
    if not refresh_token:
        raise ValueError("请填写 OAuth2 Refresh Token")
    if GOOGLE_REFRESH_TOKEN_RE.match(refresh_token):
        raise ValueError("检测到 Google 样式令牌；当前仅支持微软 Outlook/Hotmail OAuth2（Microsoft Graph）")
    if len(refresh_token) < 20 or len(refresh_token) > 4096 or any(ch.isspace() for ch in refresh_token):
        raise ValueError("OAuth2 Refresh Token 格式无效（长度不足或包含空白字符）")

    if merged.get("clear_email_password"):
        email_password = ""
    else:
        email_password = str(merged.get("email_password") or "").strip() or str(prev.get("email_password") or "").strip()
    if len(email_password) > 512:
        raise ValueError("邮箱密码过长")

    tenant = str(merged.get("tenant") or prev.get("tenant") or "").strip().lower() or default_tenant_for_email(email)
    if not TENANT_RE.match(tenant):
        raise ValueError("OAuth2 Tenant 无效（仅支持 consumers / common / organizations 或租户 UUID）")

    return {
        "provider": provider,
        "tenant": tenant,
        "email": email,
        "email_password": email_password,
        "refresh_token": refresh_token,
        "client_id": client_id,
        "recovery_email": recovery_email,
    }


def encrypt_config(cfg: dict[str, str]) -> str:
    raw = json.dumps(cfg, ensure_ascii=False, separators=(",", ":"))
    return secret_store.encrypt(raw) or ""


def decrypt_config(enc: str | None) -> dict[str, str] | None:
    if not enc or not str(enc).strip():
        return None
    raw = secret_store.decrypt(str(enc).strip())
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    if not str(data.get("refresh_token") or "").strip() or not str(data.get("client_id") or "").strip():
        return None
    return {
        "provider": str(data.get("provider") or PROVIDER_MICROSOFT_GRAPH),
        "tenant": str(data.get("tenant") or default_tenant_for_email(str(data.get("email") or ""))),
        "email": str(data.get("email") or ""),
        "email_password": str(data.get("email_password") or ""),
        "refresh_token": str(data.get("refresh_token") or ""),
        "client_id": str(data.get("client_id") or ""),
        "recovery_email": str(data.get("recovery_email") or ""),
    }


def mask_config(cfg: dict[str, str] | None) -> dict[str, Any]:
    if not cfg:
        return {
            "bound": False,
            "provider": PROVIDER_MICROSOFT_GRAPH,
            "tenant": "consumers",
            "email": "",
            "client_id": "",
            "recovery_email": "",
            "has_refresh_token": False,
            "has_email_password": False,
        }
    return {
        "bound": True,
        "provider": cfg.get("provider") or PROVIDER_MICROSOFT_GRAPH,
        "tenant": cfg.get("tenant") or "consumers",
        "email": cfg.get("email") or "",
        "client_id": cfg.get("client_id") or "",
        "recovery_email": cfg.get("recovery_email") or "",
        "has_refresh_token": bool(cfg.get("refresh_token")),
        "has_email_password": bool(cfg.get("email_password")),
    }


def load_profile_oauth(profile_id: str, *, conn: sqlite3.Connection | None = None) -> dict[str, str] | None:
    if conn is None:
        with db.session() as owned:
            return load_profile_oauth(profile_id, conn=owned)
    row = conn.execute(
        "SELECT email_otp_address, email_oauth_enc FROM profiles WHERE id=?",
        (profile_id,),
    ).fetchone()
    if row is None:
        raise KeyError("窗口不存在")
    cfg = decrypt_config(row["email_oauth_enc"])
    if cfg and not cfg["email"] and row["email_otp_address"]:
        cfg["email"] = str(row["email_otp_address"]).strip()
    return cfg


def save_profile_oauth(
    profile_id: str,
    cfg: dict[str, str],
    *,
    conn: sqlite3.Connection | None = None,
) -> None:
    if conn is None:
        with db.session() as owned:
            save_profile_oauth(profile_id, cfg, conn=owned)
            return
    enc = encrypt_config(cfg)
    cur = conn.execute(
        "UPDATE profiles SET email_otp_address=?, email_oauth_enc=?, updated_at=? WHERE id=?",
        (cfg.get("email") or "", enc, db.now(), profile_id),
    )
    if cur.rowcount == 0:
        raise KeyError("窗口不存在")


def clear_profile_oauth(profile_id: str, *, conn: sqlite3.Connection | None = None) -> None:
    if conn is None:
        with db.session() as owned:
            clear_profile_oauth(profile_id, conn=owned)
            return
    cur = conn.execute(
        "UPDATE profiles SET email_otp_address='', email_oauth_enc='', updated_at=? WHERE id=?",
        (db.now(), profile_id),
    )
    if cur.rowcount == 0:
        raise KeyError("窗口不存在")


def _parse_http_error(exc: urlerror.HTTPError) -> tuple[str, str]:
    try:
        raw = exc.read(4096).decode("utf-8", errors="replace")
        data = json.loads(raw)
        err = data.get("error")
        if isinstance(err, dict):
            return str(err.get("code") or ""), str(err.get("message") or "")
        return str(err or ""), str(data.get("error_description") or "")
    except Exception:  # noqa: BLE001
        return "", ""


def _post_token_request(url: str, form: dict[str, str], timeout: float) -> dict[str, Any]:
    encoded = urlparse.urlencode(form).encode("utf-8")
    req = urlrequest.Request(
        url,
        data=encoded,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": "Moltskin-EmailOTP/1.0",
        },
        method="POST",
    )
    try:
        with urlrequest.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urlerror.HTTPError as exc:
        code, desc = _parse_http_error(exc)
        low = f"{code} {desc}".lower()
        if "invalid_scope" in low:
            raise _InvalidScopeError(code or "invalid_scope") from exc
        if any(k in low for k in ("invalid_grant", "interaction_required", "expired", "aadsts70000", "aadsts70008")):
            hint = (
                "（检测到该令牌不含 * 号，可能是从聊天框/Markdown/富文本复制时被吞掉了星号，请直接从原始 .txt 或表格单元格复制）"
                if looks_like_stripped_ms_token(form.get("refresh_token") or "")
                else ""
            )
            raise EmailOAuthError(
                f"OAuth2 邮箱令牌已失效、过期或被撤销；请在当前窗口「... → 更换/解绑接码邮箱 → OAuth2 直连」中重新粘贴完整 Refresh Token{hint}"
            ) from exc
        if any(k in low for k in ("invalid_client", "unauthorized_client", "aadsts700016")):
            raise EmailOAuthError("OAuth2 Client ID 无效或与该令牌不匹配") from exc
        raise EmailOAuthError(f"微软 OAuth2 令牌交换失败（HTTP {exc.code}{': ' + code if code else ''}）") from exc
    except (urlerror.URLError, TimeoutError, OSError) as exc:
        raise EmailOAuthError("连接微软 OAuth2 接口超时或失败，请检查网络") from exc
    except ValueError as exc:
        raise EmailOAuthError("微软 OAuth2 接口返回格式异常") from exc


class _InvalidScopeError(EmailOAuthError):
    pass


def exchange_refresh_token(
    client_id: str,
    refresh_token: str,
    *,
    tenant: str = "consumers",
    timeout: float = 10.0,
) -> tuple[str, str]:
    """Exchange a Microsoft OAuth2 refresh token for `(access_token, rotated_refresh_token)`."""
    safe_tenant = tenant if TENANT_RE.match(tenant or "") else "consumers"
    url = TOKEN_URL_TEMPLATE.format(tenant=safe_tenant)
    base_form = {
        "client_id": client_id,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
    }
    try:
        data = _post_token_request(url, {**base_form, "scope": DEFAULT_SCOPE}, timeout)
    except _InvalidScopeError:
        try:
            data = _post_token_request(url, {**base_form, "scope": FALLBACK_SCOPE}, timeout)
        except _InvalidScopeError as exc:
            raise EmailOAuthError("该令牌未包含 Microsoft Graph 读信权限（Mail.Read）") from exc

    access_token = str(data.get("access_token") or "").strip()
    if not access_token:
        raise EmailOAuthError("微软 OAuth2 接口未返回有效 access_token")
    rotated = str(data.get("refresh_token") or "").strip()
    return access_token, (rotated if rotated and rotated != refresh_token else "")


def _parse_iso_ts(value: Any) -> float | None:
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).timestamp()
    except ValueError:
        return None


def fetch_recent_messages(
    access_token: str,
    *,
    top: int = 15,
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    """Fetch the latest inbox messages from Microsoft Graph normalized for OTP extraction."""
    safe_top = max(1, min(int(top or 15), 30))
    url = GRAPH_MESSAGES_URL.format(top=safe_top)
    req = urlrequest.Request(
        url,
        headers={
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
            "User-Agent": "Moltskin-EmailOTP/1.0",
        },
        method="GET",
    )
    try:
        with urlrequest.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urlerror.HTTPError as exc:
        code, _ = _parse_http_error(exc)
        if exc.code == 401:
            raise EmailOAuthError("Microsoft Graph 访问被拒绝（HTTP 401），令牌可能已失效") from exc
        if exc.code == 403:
            raise EmailOAuthError("该令牌缺少邮件读取权限（HTTP 403，需 Mail.Read）") from exc
        raise EmailOAuthError(f"读取微软收件箱失败（HTTP {exc.code}{': ' + code if code else ''}）") from exc
    except (urlerror.URLError, TimeoutError, OSError) as exc:
        raise EmailOAuthError("连接 Microsoft Graph 收件箱超时或失败，请检查网络") from exc
    except ValueError as exc:
        raise EmailOAuthError("Microsoft Graph 收件箱返回格式异常") from exc

    items: list[dict[str, Any]] = []
    for msg in data.get("value") or []:
        if not isinstance(msg, dict):
            continue
        subject = str(msg.get("subject") or "").strip()
        preview = str(msg.get("bodyPreview") or "").strip()
        body_obj = msg.get("body") if isinstance(msg.get("body"), dict) else {}
        body_raw = str(body_obj.get("content") or "")
        body_type = str(body_obj.get("contentType") or "").lower()
        body_text = strip_html(body_raw) if body_type == "html" else _WS_RE.sub(" ", body_raw).strip()
        sender_obj = (msg.get("from") or {}).get("emailAddress") if isinstance(msg.get("from"), dict) else {}
        sender = str((sender_obj or {}).get("address") or "").strip()
        # Include sender in snippet so domain hints match even when the subject omits the brand.
        snippet = f"{sender} {preview}".strip() if sender and sender.lower() not in preview.lower() else preview
        received_at = str(msg.get("receivedDateTime") or "").strip()
        items.append(
            {
                "id": str(msg.get("id") or ""),
                "subject": subject[:300],
                "snippet": snippet[:1000],
                "body": body_text[:6000],
                "unread": not bool(msg.get("isRead", True)),
                "from": sender,
                "received_at": received_at,
                "received_ts": _parse_iso_ts(received_at),
            }
        )
    return items


def persist_rotated_token(profile_id: str, cfg: dict[str, str], rotated_token: str) -> bool:
    if not profile_id or not rotated_token or rotated_token == cfg.get("refresh_token"):
        return False
    updated = {**cfg, "refresh_token": rotated_token}
    try:
        save_profile_oauth(profile_id, updated)
        return True
    except Exception:  # noqa: BLE001
        return False
