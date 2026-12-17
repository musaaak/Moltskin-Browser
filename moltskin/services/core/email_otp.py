"""Cross-window Email OTP (Verification Code) reader & autofill engine.

Allows any Moltskin browser profile (`profile_id`) to bind to an Email browser
profile (`email_profile_id`, e.g. Gmail, Outlook, ProtonMail, Yahoo, 163/QQ/Corporate Webmail).
When a website sends a 4–8 digit verification code to the user's email:
  1. Detects single OTP inputs (`autocomplete="one-time-code"`, `验证码`, etc.) AND
     4–8 box segmented OTP inputs (`maxlength="1"` digit cells).
  2. Automatically wakes the bound Email window silently in background if hibernated/closed,
     reads the newest matching verification email from the webmail DOM (including opening
     the top unread verification email if the list snippet hides the code), and swaps the
     email window back out to save RAM if it was temporarily woken.
  3. Types the code with humanized keystrokes into the target window.
"""
from __future__ import annotations

import json
import math
import re
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import cdp, config, db, email_oauth, memory_governor, social_accounts

_EMAIL_LOCK = threading.Lock()


def _is_mail_item_within_cutoff(item: dict[str, Any], cutoff_ts: float) -> bool:
    """Return True if item's received_ts is a valid finite timestamp >= cutoff_ts.

    Fails CLOSED: returns False for None, bool, non-numeric, NaN, inf, or stale timestamps.
    """
    received_ts = item.get("received_ts")
    if received_ts is None or isinstance(received_ts, bool):
        return False
    try:
        ts = float(received_ts)
    except (TypeError, ValueError):
        return False
    if not math.isfinite(ts):
        return False
    return ts >= cutoff_ts

_WEBMAIL_DOMAINS = (
    "mail.google.com",
    "outlook.live.com",
    "outlook.office.com",
    "outlook.office365.com",
    "mail.proton.me",
    "mail.yahoo.com",
    "mail.163.com",
    "mail.126.com",
    "mail.qq.com",
    "wx.mail.qq.com",
    "qiye.aliyun.com",
    "mail.zoho.com",
    "fastmail.com",
)

_BRAND_HINTS_BY_HOST: dict[str, tuple[str, ...]] = {
    "x.com": ("x.com", "twitter", " x "),
    "twitter.com": ("twitter", "x.com"),
    "tiktok.com": ("tiktok",),
    "instagram.com": ("instagram",),
    "facebook.com": ("facebook", "meta"),
    "reddit.com": ("reddit",),
    "youtube.com": ("google", "youtube"),
    "google.com": ("google",),
    "discord.com": ("discord",),
    "linkedin.com": ("linkedin",),
    "pinterest.com": ("pinterest",),
    "threads.net": ("threads", "instagram"),
    "xiaohongshu.com": ("小红书", "xiaohongshu", "rednote"),
    "douyin.com": ("抖音", "douyin"),
    "bilibili.com": ("bilibili", "哔哩哔哩", "b站"),
    "chatgpt.com": ("openai", "chatgpt"),
    "openai.com": ("openai", "chatgpt"),
    "claude.ai": ("anthropic", "claude"),
    "anthropic.com": ("anthropic", "claude"),
    "deepseek.com": ("deepseek", "深度求索"),
    "perplexity.ai": ("perplexity",),
    "grok.com": ("grok", "x.ai", "xai"),
    "amazon.": ("amazon", "亚马逊"),
    "shopify.com": ("shopify",),
    "shopee.": ("shopee", "虾皮"),
    "temu.com": ("temu",),
    "ebay.": ("ebay",),
    "etsy.com": ("etsy",),
    "github.com": ("github",),
}

_OTP_CONTEXT_RE = re.compile(
    r"(验证码|校验码|动态码|安全码|确认码|登录码|授权码|验证代码|認證碼|驗證碼|"
    r"認証コード|確認コード|セキュリティコード|인증\s*코드|인증\s*번호|보안\s*코드|"
    r"verification|verify|security\s*code|confirmation\s*code|login\s*code|"
    r"auth(?:entication)?\s*code|one[-\s]?time|passcode|\botp\b|sign[-\s]?in\s*code|access\s*code|temporary\s*code|"
    r"\bcode\s+is\b|\byour\s+[a-z0-9_-]{2,20}\s+code\b|\bis\s+your\b.{0,30}\bcode\b|"
    r"mã\s+(?:xác\s*(?:minh|nhận|thực)|bảo\s*mật|đăng\s*nhập)|là\s+mã\b|mã\s+[a-z0-9_-]{2,20}\s+của\s+bạn|"
    r"\bkode\s+(?:verifikasi|keamanan|masuk|otp)\b|\badalah\s+kode\b|\bkod\s+(?:pengesahan|keselamatan)\b|"
    r"\bcódigo\s+(?:de\s+(?:verificación|seguridad|acceso|inicio|verificação|segurança)|es\b|é\b)|"
    r"\bes\s+tu\s+código\b|\bé\s+(?:o\s+)?seu\s+código\b|"
    r"\bcode\s+de\s+(?:vérification|sécurité|connexion|confirmation)\b|"
    r"\b(?:bestätigungs|sicherheits|verifizierungs)code\b|"
    r"\bcodice\s+di\s+(?:verifica|sicurezza|accesso)\b|"
    r"\b(?:doğrulama|güvenlik|giriş)\s+kodu\b|"
    r"\bкод\s+(?:подтверждения|безопасности|входа|доступа)\b|"
    r"รหัสยืนยัน|รหัสความปลอดภัย|คือรหัสของคุณ)",
    re.IGNORECASE,
)

# High-confidence cue right before the code, e.g. "验证码：482910" or "verification code is 482-910"
_CUE_BEFORE_CODE_RE = re.compile(
    r"(?:验证码|校验码|安全码|确认码|动态码|授权码|驗證碼|"
    r"(?:verification|security|confirmation|login|auth(?:entication)?|one[-\s]?time|sign[-\s]?in|access)?\s*code|"
    r"passcode|\botp\b)"
    r"(?:[\s:：为是\-—]|is|below){0,18}"
    r"([0-9]{3}-[0-9]{3}|[0-9]{4,8}|[A-Z0-9]{6})\b",
    re.IGNORECASE,
)

_CUE_AFTER_CODE_RE = re.compile(
    r"\b([0-9]{3}-[0-9]{3}|[0-9]{4,8})\s+"
    r"(?:is\s+your\s+(?:[a-z0-9_-]{1,20}\s+){0,3}code|"
    r"là\s+mã\b|adalah\s+kode\b|es\s+tu\s+código\b|é\s+(?:o\s+)?seu\s+código\b|"
    r"est\s+votre\s+code\b|ist\s+(?:dein|ihr)\s+code\b|คือรหัส)",
    re.IGNORECASE,
)

# Standalone 4-8 digit numeric code or 123-456 hyphenated code
_STANDALONE_DIGITS_RE = re.compile(
    r"(?<![0-9A-Za-z:/._#-])([0-9]{3}-[0-9]{3}|[0-9]{4,8})(?![0-9A-Za-z:/._%-]|px\b|ms\b)"
)

_DETECT_OTP_TARGETS_JS = r"""
(() => {
  const isVisible = (el) => {
    if (!el || el.disabled || el.readOnly) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 6 || r.height < 6) return false;
    const st = window.getComputedStyle(el);
    return st.visibility !== 'hidden' && st.display !== 'none' && Number(st.opacity || '1') > 0.05;
  };
  const cssSelector = (el) => {
    if (!el) return '';
    if (el.id) {
      const byId = '#' + CSS.escape(el.id);
      try { if (document.querySelectorAll(byId).length === 1) return byId; } catch (_) {}
    }
    for (const attr of ['name', 'data-testid', 'aria-label', 'placeholder', 'autocomplete']) {
      const v = el.getAttribute(attr);
      if (v && v.length <= 80) {
        const c = `${el.tagName.toLowerCase()}[${attr}="${CSS.escape(v)}"]`;
        try { if (document.querySelectorAll(c).length === 1) return c; } catch (_) {}
      }
    }
    // Build unique structural path up to 4 levels
    const parts = [];
    let cur = el;
    for (let depth = 0; cur && cur.nodeType === 1 && depth < 5; depth++) {
      const tag = cur.tagName.toLowerCase();
      if (cur.id) {
        parts.unshift('#' + CSS.escape(cur.id));
        break;
      }
      const parent = cur.parentElement;
      if (!parent) {
        parts.unshift(tag);
        break;
      }
      const siblings = Array.from(parent.children).filter((c) => c.tagName === cur.tagName);
      const idx = siblings.indexOf(cur) + 1;
      parts.unshift(`${tag}:nth-of-type(${idx})`);
      cur = parent;
      const sel = parts.join(' > ');
      try { if (document.querySelectorAll(sel).length === 1) return sel; } catch (_) {}
    }
    return parts.join(' > ');
  };

  const rawInputs = Array.from(
    document.querySelectorAll('input:not([type="hidden"]):not([type="submit"]):not([type="button"]):not([type="checkbox"]):not([type="radio"]):not([type="file"]):not([type="password"])')
  ).filter(isVisible);
  const openDialogs = Array.from(document.querySelectorAll('dialog[open], [role="dialog"], [aria-modal="true"]')).filter(isVisible);
  if (openDialogs.length && rawInputs.length > 1) {
    const rankOf = (el) => {
      for (let i = openDialogs.length - 1; i >= 0; i--) {
        if (openDialogs[i].contains(el)) return i;
      }
      return -1;
    };
    rawInputs.sort((a, b) => rankOf(b) - rankOf(a));
  }

  const hintOf = (el) => [
    el.getAttribute('autocomplete') || '',
    el.getAttribute('name') || '',
    el.getAttribute('id') || '',
    el.getAttribute('placeholder') || '',
    el.getAttribute('aria-label') || '',
    el.getAttribute('data-testid') || '',
  ].join(' ').toLowerCase();

  const dialogText = openDialogs.slice().reverse().map((d) => (d.innerText || '').slice(0, 1500)).join('\n');
  const bodyText = (dialogText ? dialogText + '\n' : '') + ((document.body && document.body.innerText) || '').slice(0, 3500);
  const emailHint = /(邮箱|邮件|email|inbox|sent\s+(?:a\s+|you\s+a\s+)?code|check\s+your\s+mail|check\s+your\s+email)/i.test(bodyText);
  const smsHint = /(手机|短信|电话|sms|text\s+message|phone\s+number|mobile)/i.test(bodyText);
  const pageHasOtpCopy = /(验证码|校验码|安全码|确认码|动态码|verification\s*code|security\s*code|confirmation\s*code|enter\s+(?:the\s+)?(?:\d[-\s]?digit\s+)?code|\d[-\s]?digit\s*code|one[-\s]?time\s*code|mã\s*xác|kode\s*verifikasi|código)/i.test(bodyText);

  // 1. Check for segmented 4..8 single-digit OTP boxes (e.g. 6 adjacent maxlength=1 boxes)
  const singleCharInputs = rawInputs.filter((el) => {
    const t = (el.getAttribute('type') || 'text').toLowerCase();
    if (!['text', 'tel', 'number', ''].includes(t)) return false;
    const h = hintOf(el);
    if (/search|搜索/.test(h)) return false;
    const ml = el.maxLength;
    const r = el.getBoundingClientRect();
    return ml === 1 || (r.width >= 22 && r.width <= 76 && r.height >= 24 && r.height <= 84 && (el.inputMode === 'numeric' || acIsOtp(el) || pageHasOtpCopy));
  });
  function acIsOtp(el) {
    return (el.getAttribute('autocomplete') || '').toLowerCase() === 'one-time-code';
  }

  if (singleCharInputs.length >= 4) {
    // Group by approximate vertical row (top within 18px)
    const rows = [];
    for (const el of singleCharInputs) {
      const top = el.getBoundingClientRect().top;
      let row = rows.find((g) => Math.abs(g.top - top) < 18);
      if (!row) {
        row = { top, items: [] };
        rows.push(row);
      }
      row.items.push(el);
    }
    const bestRow = rows.find((g) => g.items.length >= 4 && g.items.length <= 8);
    if (bestRow) {
      bestRow.items.sort((a, b) => a.getBoundingClientRect().left - b.getBoundingClientRect().left);
      const sels = bestRow.items.map(cssSelector).filter(Boolean);
      if (sels.length === bestRow.items.length) {
        const vals = bestRow.items.map((el) => String(el.value || '').trim());
        const userTyping = bestRow.items.some((el) => document.activeElement === el && vals.some((v) => v.length > 0));
        return {
          found: true,
          mode: 'segmented',
          selector: sels[0],
          selectors: sels,
          expected_len: sels.length,
          is_empty: vals.every((v) => v === ''),
          user_typing: userTyping,
          email_hint: emailHint,
          sms_hint: smsHint,
          url: location.href,
        };
      }
    }
  }

  // 2. Check for single OTP input field
  let otpEl = rawInputs.find((el) => {
    const h = hintOf(el);
    if (/search|搜索/.test(h) || (el.getAttribute('role') || '') === 'searchbox') return false;
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    return ac === 'one-time-code' || /\b(otp|totp|2fa|mfa|two.?factor|verification.?code|verify.?code|auth.?code|security.?code|confirmation.?code|login.?code|passcode|\d[-\s]?digit\s*code|enter\s+(?:the\s+)?code|one.?time.?code|pin\s*code)\b|(验证码|校验码|动态码|安全码|确认码|请输入\d位|mã\s*xác|kode\s*verifikasi|código)/.test(h);
  }) || null;

  if (!otpEl && pageHasOtpCopy && rawInputs.length >= 1 && rawInputs.length <= 3) {
    otpEl = rawInputs.find((el) => {
      const t = (el.getAttribute('type') || 'text').toLowerCase();
      const h = hintOf(el);
      if (!['text', 'tel', 'number', ''].includes(t)) return false;
      if (/search|搜索|email|user|phone|name/.test(h)) return false;
      return true;
    }) || null;
  }

  if (!otpEl) {
    return { found: false, url: location.href, email_hint: emailHint, sms_hint: smsHint };
  }
  let ml = (otpEl.maxLength >= 4 && otpEl.maxLength <= 8) ? otpEl.maxLength : 0;
  if (!ml) {
    const dm = hintOf(otpEl).match(/\b([4-8])[-\s]?digit\b/);
    if (dm) ml = Number(dm[1]) || 0;
  }
  const val = String(otpEl.value || '').trim();
  return {
    found: true,
    mode: 'single',
    selector: cssSelector(otpEl),
    selectors: [],
    expected_len: ml,
    is_empty: val.length === 0,
    user_typing: document.activeElement === otpEl && val.length > 0,
    email_hint: emailHint,
    sms_hint: smsHint,
    url: location.href,
  };
})()
"""

_SCRAPE_WEBMAIL_JS = r"""
(() => {
  const items = [];
  const clean = (s) => String(s || '').replace(/\s+/g, ' ').trim();

  // 1. Check any open email detail body (main DOM + same-origin iframes such as QQ/163/Roundcube)
  const detailSelectors = [
    '.a3s.aiL',                           // Gmail opened message body
    '[aria-label*="Message body" i]',     // Outlook / Proton
    '[data-test-id="message-view-body"]', // Yahoo Mail
    '.protonmail_quote, #proton-root [role="region"]',
    '.mail-content, .readmail_content, #mailContentContainer, .message-body, article'
  ];
  let openBodyParts = [];
  for (const sel of detailSelectors) {
    for (const el of document.querySelectorAll(sel)) {
      const r = el.getBoundingClientRect();
      if (r.width > 80 && r.height > 20) {
        const t = clean(el.innerText || el.textContent);
        if (t.length >= 8) openBodyParts.push(t.slice(0, 1800));
      }
    }
  }
  for (const frame of document.querySelectorAll('iframe')) {
    try {
      const doc = frame.contentDocument;
      if (doc && doc.body) {
        const ft = clean(doc.body.innerText || doc.body.textContent);
        if (ft.length >= 8) openBodyParts.push(ft.slice(0, 1800));
      }
    } catch (_) {}
  }
  if (openBodyParts.length) {
    const subjEl = document.querySelector('h2.hP, [role="heading"], .subject, [data-test-id="message-group-subject-text"]');
    items.push({
      sender: '',
      subject: clean(subjEl ? subjEl.innerText : document.title).slice(0, 220),
      snippet: '',
      body: openBodyParts.join('\n').slice(0, 2600),
      unread: true,
      click_selector: '',
    });
  }

  // 2. Scrape top inbox list rows across Gmail, Outlook, Proton, Yahoo, QQ, 163 & generic webmail
  const rowQueries = [
    'tr.zA',                                    // Gmail
    '[data-convid], div[role="option"]',        // Outlook Web
    '[data-testid*="message-item"]',            // ProtonMail
    '[data-test-id="message-list-item"]',       // Yahoo Mail
    '.mail-item, tr[id*="mail"], [role="listitem"], tbody tr'
  ];
  const seenNodes = new Set();
  const rowNodes = [];
  for (const q of rowQueries) {
    for (const n of document.querySelectorAll(q)) {
      if (seenNodes.has(n)) continue;
      const r = n.getBoundingClientRect();
      if (r.width < 120 || r.height < 18 || r.height > 240) continue;
      const txt = clean(n.innerText || n.textContent);
      if (txt.length < 6) continue;
      seenNodes.add(n);
      rowNodes.push(n);
      if (rowNodes.length >= 14) break;
    }
    if (rowNodes.length >= 6) break;
  }

  rowNodes.slice(0, 12).forEach((node, idx) => {
    const tagAttr = `moltskin-mail-row-${idx}`;
    try { node.setAttribute('data-moltskin-mail-row', tagAttr); } catch (_) {}
    const cls = String(node.className || '');
    const aria = String(node.getAttribute('aria-label') || '');
    const unread = /\b(zE|unread|is-unread|font-bold)\b/i.test(cls) || /未读|unread/i.test(aria);
    const fullText = clean((aria ? aria + ' ' : '') + (node.innerText || node.textContent));
    items.push({
      sender: '',
      subject: fullText.slice(0, 360),
      snippet: fullText.slice(0, 600),
      body: '',
      unread,
      click_selector: `[data-moltskin-mail-row="${tagAttr}"]`,
    });
  });

  return {
    url: location.href,
    title: document.title || '',
    items,
  };
})()
"""


def domain_hints_for_url(url: str, fallback_platform: str = "") -> tuple[str, ...]:
    hints: list[str] = []
    parsed = urlparse((url or "").strip())
    host = (parsed.hostname or "").lower()
    if host:
        for key, vals in _BRAND_HINTS_BY_HOST.items():
            if key in host:
                hints.extend(vals)
        parts = [p for p in host.split(".") if p not in ("www", "app", "auth", "login", "account", "accounts", "creator", "seller", "studio", "com", "net", "org", "io", "ai", "cn", "co")]
        for p in parts:
            if len(p) >= 2 and p not in hints:
                hints.append(p)
    if fallback_platform:
        for p in str(fallback_platform).split(","):
            clean_p = p.strip().lower()
            if clean_p and clean_p not in hints:
                hints.append(clean_p)
    return tuple(hints)


def _normalize_code_token(raw_tok: str) -> str:
    clean = (raw_tok or "").strip().replace("-", "")
    return clean


def _looks_like_noise_number(code: str) -> bool:
    if not code:
        return True
    if code.isdigit() and len(code) == 4 and 2020 <= int(code) <= 2035:
        return True
    return False


def extract_otp_from_mail_items(
    items: list[dict[str, Any]],
    *,
    domain_hints: tuple[str, ...] = (),
    expected_len: int = 0,
) -> dict[str, Any] | None:
    """Score candidate inbox rows / opened email body and return the highest-confidence OTP code."""
    best: dict[str, Any] | None = None
    low_hints = tuple(h.lower() for h in domain_hints if h)

    for idx, item in enumerate(items or []):
        subj = str(item.get("subject") or "")
        snip = str(item.get("snippet") or "")
        body = str(item.get("body") or "")
        combined = " \n ".join(part for part in (subj, snip, body) if part).strip()
        if not combined or not _OTP_CONTEXT_RE.search(combined):
            continue

        low_text = combined.lower()
        matched_domain = any(h in low_text for h in low_hints) if low_hints else False

        candidates: list[tuple[str, bool]] = []
        for m in _CUE_BEFORE_CODE_RE.finditer(combined):
            tok = _normalize_code_token(m.group(1))
            if not (4 <= len(tok) <= 8):
                continue
            # Alphanumeric codes must contain at least 1 digit so English words like "BELOW1" or "PLEASE" never match
            if not tok.isdigit() and not (tok.isalnum() and tok.upper() == tok and any(c.isdigit() for c in tok)):
                continue
            candidates.append((tok, True))

        for m in _CUE_AFTER_CODE_RE.finditer(combined):
            tok = _normalize_code_token(m.group(1))
            if 4 <= len(tok) <= 8 and not _looks_like_noise_number(tok):
                candidates.append((tok, True))

        for m in _STANDALONE_DIGITS_RE.finditer(combined):
            tok = _normalize_code_token(m.group(1))
            if not (4 <= len(tok) <= 8) or _looks_like_noise_number(tok):
                continue
            candidates.append((tok, False))

        for code, from_cue in candidates:
            if expected_len in (4, 5, 6, 7, 8) and len(code) != expected_len:
                continue
            if not code.isdigit() and not from_cue:
                continue
            score = max(10, 100 - idx * 7)
            if matched_domain:
                score += 65
            if from_cue:
                score += 35
            if len(code) == (expected_len or 6):
                score += 22
            if code.isdigit():
                score += 10
            if item.get("unread"):
                score += 14

            if best is None or score > int(best["score"]):
                best = {
                    "code": code,
                    "subject": subj[:140],
                    "sender": str(item.get("sender") or item.get("from") or "")[:80],
                    "received_at": str(item.get("received_at") or "")[:40],
                    "matched_domain": matched_domain,
                    "score": score,
                }

    return best


def detect_target_otp_field(profile_dir: str | Path, *, target_id: str = "") -> dict[str, Any]:
    """Locate a single or segmented OTP verification input in `profile_dir`."""
    pdir = str(profile_dir)
    with cdp.CDPBrowserSession(pdir, timeout=3.5) as session:
        if target_id:
            sid, target = session.attach_page(target_id)
            det = session.eval_isolated(sid, _DETECT_OTP_TARGETS_JS) or {}
            det["target_id"] = target["target_id"]
            det["domain_hints"] = list(domain_hints_for_url(str(det.get("url") or target.get("url") or "")))
            return det

        pages = session.page_targets()
        fallback_det: dict[str, Any] = {"found": False, "target_id": "", "url": "", "domain_hints": []}
        for page in pages:
            url = str(page.get("url") or "")
            if not url.startswith(("http://", "https://")) or "/workbench/" in url:
                continue
            tid = str(page.get("target_id") or "")
            if not tid:
                continue
            try:
                sid, _ = session.attach_page(tid)
                det = session.eval_isolated(sid, _DETECT_OTP_TARGETS_JS) or {}
            except Exception:  # noqa: BLE001
                continue
            det["target_id"] = tid
            det["domain_hints"] = list(domain_hints_for_url(str(det.get("url") or url)))
            if det.get("found"):
                return det
            fallback_det = det
        return fallback_det


def fill_otp_into_target(
    profile_dir: str | Path,
    detected: dict[str, Any],
    code: str,
    *,
    submit: bool = False,
) -> bool:
    """Human-type `code` into either a single OTP input or 4..8 segmented single-digit inputs."""
    pdir = str(profile_dir)
    clean_code = (code or "").strip()
    if not clean_code or not detected.get("found"):
        return False
    tid = str(detected.get("target_id") or "")
    mode = str(detected.get("mode") or "single")

    if mode == "segmented":
        selectors = list(detected.get("selectors") or [])
        if not selectors:
            return False
        # Strategy 1: Fill first box with full string or sequential key presses; then verify each cell
        for idx, sel in enumerate(selectors[: len(clean_code)]):
            ch = clean_code[idx]
            cdp.fill(
                pdir,
                sel,
                ch,
                target_id=tid,
                clear=True,
                submit=False,
                humanize_input=True,
                speed=1.45,
            )
        if submit:
            cdp.press_key(pdir, "Enter", target_id=tid, humanize_input=True)
        return True

    sel = str(detected.get("selector") or "")
    if not sel:
        return False
    cdp.fill(
        pdir,
        sel,
        clean_code,
        target_id=tid,
        clear=True,
        submit=submit,
        humanize_input=True,
        speed=1.25,
    )
    return True


def _resolve_email_home_url(email_prof: Any) -> str:
    try:
        urls = json.loads(email_prof["startup_urls"] or "[]")
        for u in urls:
            if str(u).startswith(("http://", "https://")):
                return str(u)
    except Exception:  # noqa: BLE001
        pass
    plats = social_accounts.parse_platforms(email_prof["social_platform"] or "")
    for pk in plats:
        meta = social_accounts.SOCIAL_PLATFORMS.get(pk) or {}
        if meta.get("home_url"):
            return str(meta["home_url"])
        if meta.get("url"):
            return str(meta["url"])
    return "https://mail.google.com/"


def _pick_or_open_webmail_tab(email_dir: Path, email_prof: Any) -> str:
    with cdp.CDPBrowserSession(email_dir, timeout=4.0) as session:
        pages = session.page_targets()
        for p in pages:
            u = str(p.get("url") or "").lower()
            if any(dom in u for dom in _WEBMAIL_DOMAINS):
                return str(p.get("target_id") or "")
        for p in pages:
            u = str(p.get("url") or "")
            if u.startswith(("http://", "https://")) and "/workbench/" not in u:
                return str(p.get("target_id") or "")

    home_url = _resolve_email_home_url(email_prof)
    nav = cdp.navigate(email_dir, home_url, wait_until="domcontentloaded", timeout=18.0)
    time.sleep(1.2)
    return str((nav or {}).get("target_id") or "")


def _read_otp_once_from_running_email_dir(
    email_dir: Path,
    email_prof: Any,
    *,
    domain_hints: tuple[str, ...] = (),
    expected_len: int = 0,
) -> dict[str, Any] | None:
    mail_tid = _pick_or_open_webmail_tab(email_dir, email_prof)
    raw = cdp.evaluate(email_dir, _SCRAPE_WEBMAIL_JS, target_id=mail_tid)
    scraped = raw.get("result") if isinstance(raw, dict) else None
    if not isinstance(scraped, dict):
        return None
    items = scraped.get("items") if isinstance(scraped.get("items"), list) else []
    found = extract_otp_from_mail_items(items, domain_hints=domain_hints, expected_len=expected_len)
    if found is not None:
        return found

    # If the top matching inbox row only showed a subject ("Your verification code") without snippet digits, click to open it
    low_hints = tuple(h.lower() for h in domain_hints if h)
    for it in items:
        click_sel = str(it.get("click_selector") or "")
        txt = f"{it.get('subject') or ''} {it.get('snippet') or ''}"
        if not click_sel or not _OTP_CONTEXT_RE.search(txt):
            continue
        if low_hints and not any(h in txt.lower() for h in low_hints):
            continue
        try:
            cdp.click(email_dir, selector=click_sel, target_id=mail_tid, humanize_input=True)
            time.sleep(1.1)
            raw2 = cdp.evaluate(email_dir, _SCRAPE_WEBMAIL_JS, target_id=mail_tid)
            scraped2 = raw2.get("result") if isinstance(raw2, dict) else None
            items2 = (scraped2 or {}).get("items") if isinstance(scraped2, dict) else []
            if isinstance(items2, list):
                found2 = extract_otp_from_mail_items(items2, domain_hints=domain_hints, expected_len=expected_len)
                if found2 is not None:
                    return found2
        except Exception:  # noqa: BLE001
            pass
        break
    return None


def _autofill_via_oauth(
    profile_id: str,
    oauth_cfg: dict[str, str],
    *,
    target_id: str,
    target_running: bool,
    target_dir: str,
    detected: dict[str, Any],
    hints: tuple[str, ...],
    expected_len: int,
    submit: bool,
    timeout_sec: float,
    fill_if_possible: bool,
    max_age_sec: float | None,
) -> dict[str, Any]:
    label = oauth_cfg.get("email") or "OAuth2 邮箱"
    req_timeout = max(5.0, min(float(timeout_sec or 12.0), 15.0))
    with email_oauth.profile_lock(profile_id):
        fresh_cfg = email_oauth.load_profile_oauth(profile_id) or oauth_cfg
        access_token, rotated_token = email_oauth.exchange_refresh_token(
            fresh_cfg["client_id"],
            fresh_cfg["refresh_token"],
            tenant=fresh_cfg.get("tenant") or "consumers",
            timeout=req_timeout,
        )
        rotated = email_oauth.persist_rotated_token(profile_id, fresh_cfg, rotated_token)

    deadline = time.time() + max(0.0, min(float(timeout_sec if timeout_sec is not None else 12.0), 30.0))
    cutoff_ts = (time.time() - float(max_age_sec)) if (max_age_sec and max_age_sec > 0) else None
    found_otp: dict[str, Any] | None = None
    while True:
        items = email_oauth.fetch_recent_messages(access_token, top=15, timeout=req_timeout)
        if cutoff_ts is not None:
            items = [it for it in items if _is_mail_item_within_cutoff(it, cutoff_ts)]
        found_otp = extract_otp_from_mail_items(items, domain_hints=hints, expected_len=expected_len)
        if found_otp is not None or time.time() >= deadline:
            break
        remaining = deadline - time.time()
        if remaining <= 0.2:
            break
        time.sleep(min(2.5, remaining))

    if found_otp is None:
        raise LookupError(f"在 OAuth2 邮箱「{label}」收件箱中暂未找到匹配的验证码邮件（请确认邮件已送达）")

    filled = False
    if fill_if_possible and target_running:
        if not detected.get("found"):
            try:
                detected = detect_target_otp_field(target_dir, target_id=target_id)
            except Exception:  # noqa: BLE001
                pass
        if detected.get("found"):
            try:
                filled = fill_otp_into_target(target_dir, detected, found_otp["code"], submit=submit)
            except Exception:  # noqa: BLE001
                filled = False

    db.log(
        "profile.email_otp",
        profile_id,
        {
            "source": "oauth2",
            "provider": oauth_cfg.get("provider") or email_oauth.PROVIDER_MICROSOFT_GRAPH,
            "email_address": oauth_cfg.get("email") or "",
            "filled": filled,
            "mode": detected.get("mode") if filled else "",
            "woke_email_window": False,
            "rotated_token": rotated,
        },
    )
    return {
        "profile_id": profile_id,
        "source": "oauth2",
        "email_profile_id": "",
        "email_profile_name": label,
        "email_address": oauth_cfg.get("email") or "",
        "code": found_otp["code"],
        "subject": found_otp["subject"],
        "received_at": found_otp.get("received_at") or "",
        "matched_domain": found_otp["matched_domain"],
        "filled": filled,
        "input_mode": str(detected.get("mode") or "") if filled else "",
        "woke_email_window": False,
        "rotated_token": rotated,
    }


def autofill_email_otp_for_profile(
    profile_id: str,
    *,
    target_id: str = "",
    submit: bool = False,
    timeout_sec: float = 12.0,
    fill_if_possible: bool = True,
    max_age_sec: float | None = None,
) -> dict[str, Any]:
    """Read the latest verification code via bound OAuth2 mailbox or email window and fill it."""
    from . import launcher

    with db.session() as conn:
        prof = conn.execute("SELECT * FROM profiles WHERE id=?", (profile_id,)).fetchone()
        if prof is None:
            raise KeyError("窗口不存在")
        email_pid = (prof["email_profile_id"] if "email_profile_id" in prof.keys() else None) or ""
        oauth_enc = (prof["email_oauth_enc"] if "email_oauth_enc" in prof.keys() else "") or ""
        oauth_addr = (prof["email_otp_address"] if "email_otp_address" in prof.keys() else "") or ""
        oauth_cfg = email_oauth.decrypt_config(oauth_enc) if oauth_enc else None
        if oauth_cfg and not oauth_cfg["email"] and oauth_addr:
            oauth_cfg["email"] = str(oauth_addr).strip()
        if not oauth_cfg and not email_pid:
            raise ValueError("该窗口尚未绑定接码邮箱，请先在窗口更多菜单中配置 OAuth2 邮箱直连或绑定邮箱窗口")
        email_prof = None
        if not oauth_cfg:
            email_prof = conn.execute("SELECT * FROM profiles WHERE id=?", (email_pid,)).fetchone()
            if email_prof is None:
                raise ValueError("绑定的接码邮箱窗口已被删除，请重新绑定")
        target_sess = conn.execute(
            "SELECT id FROM sessions WHERE profile_id=? AND state IN ('starting','running') LIMIT 1",
            (profile_id,),
        ).fetchone()

    target_running = target_sess is not None
    target_dir = config.stored_profile_directory(profile_id, prof["user_data_dir"])
    detected: dict[str, Any] = {"found": False, "expected_len": 0, "domain_hints": []}
    if target_running:
        try:
            detected = detect_target_otp_field(target_dir, target_id=target_id)
        except Exception:  # noqa: BLE001
            pass

    hints = tuple(detected.get("domain_hints") or domain_hints_for_url("", prof["social_platform"] or ""))
    expected_len = int(detected.get("expected_len") or 0)

    if oauth_cfg is not None:
        return _autofill_via_oauth(
            profile_id,
            oauth_cfg,
            target_id=target_id,
            target_running=target_running,
            target_dir=str(target_dir),
            detected=detected,
            hints=hints,
            expected_len=expected_len,
            submit=submit,
            timeout_sec=timeout_sec,
            fill_if_possible=fill_if_possible,
            max_age_sec=max_age_sec,
        )

    woke_email = False
    email_dir = config.stored_profile_directory(email_pid, email_prof["user_data_dir"])

    with _EMAIL_LOCK, memory_governor.WindowLease(email_pid, "email_otp_read") as lease:
        with db.session() as conn:
            email_sess = conn.execute(
                "SELECT id FROM sessions WHERE profile_id=? AND state IN ('starting','running') LIMIT 1",
                (email_pid,),
            ).fetchone()
        email_was_running = email_sess is not None
        found_otp: dict[str, Any] | None = None
        if not email_was_running:
            memory_governor.ensure_capacity_for_launch(email_pid, force_evict_idle=True)
            launcher.launch(email_pid, actor="email-otp", background=True)
            woke_email = True
            if not email_prof["pinned_resident"] and db.get_setting("memory_governor_enabled", True):
                lease.hibernate_after = "email_otp_complete"
            time.sleep(1.2)

        deadline = time.time() + max(1.0, min(float(timeout_sec or 12.0), 30.0))
        attempt = 0
        while True:
            attempt += 1
            try:
                found_otp = _read_otp_once_from_running_email_dir(
                    email_dir,
                    email_prof,
                    domain_hints=hints,
                    expected_len=expected_len,
                )
            except Exception:  # noqa: BLE001
                found_otp = None
            if found_otp is not None or time.time() >= deadline:
                break
            # Soft-reload webmail tab on retry so newly delivered mail shows up
            if attempt == 2:
                try:
                    mail_tid = _pick_or_open_webmail_tab(email_dir, email_prof)
                    cdp.reload_page(email_dir, target_id=mail_tid, wait_until="domcontentloaded", timeout=10.0)
                except Exception:  # noqa: BLE001
                    pass
            time.sleep(2.4)

    if found_otp is None:
        raise LookupError(f"在邮箱窗口「{email_prof['name']}」收件箱中暂未找到匹配的验证码邮件（请确认该邮箱窗口已登录且邮件已送达）")

    filled = False
    if fill_if_possible and target_running:
        # Re-detect in case the OTP input appeared while waiting for the email
        if not detected.get("found"):
            try:
                detected = detect_target_otp_field(target_dir, target_id=target_id)
            except Exception:  # noqa: BLE001
                pass
        if detected.get("found"):
            try:
                filled = fill_otp_into_target(target_dir, detected, found_otp["code"], submit=submit)
            except Exception:  # noqa: BLE001
                filled = False

    db.log(
        "profile.email_otp",
        profile_id,
        {
            "email_profile_id": email_pid,
            "email_profile_name": email_prof["name"],
            "filled": filled,
            "mode": detected.get("mode") if filled else "",
            "woke_email_window": woke_email,
        },
    )
    return {
        "profile_id": profile_id,
        "source": "email_window",
        "email_profile_id": email_pid,
        "email_profile_name": email_prof["name"],
        "code": found_otp["code"],
        "subject": found_otp["subject"],
        "matched_domain": found_otp["matched_domain"],
        "filled": filled,
        "input_mode": str(detected.get("mode") or "") if filled else "",
        "woke_email_window": woke_email,
    }
