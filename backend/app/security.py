"""
MyRydeLink Defense-in-Depth Security Core (OWASP Top 10 Aligned).

Implements:
- Memory-hard password hashing (scrypt N=32768, r=8, p=1) with backward-compatible PBKDF2-SHA256 verification
- Authenticated encryption at rest (HKDF-SHA256 + CTR-PRF + HMAC-SHA256 Encrypt-then-MAC) for PII & KYC files
- RBAC (Role-Based), ABAC (Attribute-Based), and DAC (Discretionary) Access Control policy engine
- XSS sanitization, SSRF URL validation, SQLi/XSS/Traversal attack signature detection
- Short-lived scoped ephemeral tickets for real-time SSE streams & protected document image access
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import time
from typing import Any
from urllib.parse import urlparse

from app.config import settings
from app.database import redis_client

# ==============================================================================
# 1. MEMORY-HARD PASSWORD HASHING (OWASP Password Storage Cheat Sheet)
# ==============================================================================

SCRYPT_N = 32768
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
PBKDF2_MIN_ITERATIONS = 600_000


def hash_password_strong(password: str) -> str:
    """Hash password using memory-hard scrypt (resistant to GPU/ASIC brute-force)."""
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=64 * 1024 * 1024,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${dk.hex()}"


def verify_password_strong(password: str, stored_hash: str | None) -> tuple[bool, bool]:
    """
    Verify password against scrypt or legacy pbkdf2_sha256 hashes.
    Returns (is_valid, needs_rehash).
    """
    if not stored_hash or "$" not in stored_hash:
        return False, False

    parts = stored_hash.split("$")
    if parts[0] == "scrypt" and len(parts) == 6:
        try:
            n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
            salt = bytes.fromhex(parts[4])
            expected = bytes.fromhex(parts[5])
            dk = hashlib.scrypt(
                password.encode("utf-8"),
                salt=salt,
                n=n,
                r=r,
                p=p,
                maxmem=64 * 1024 * 1024,
                dklen=len(expected),
            )
            ok = hmac.compare_digest(dk, expected)
            return ok, (ok and n < SCRYPT_N)
        except Exception:
            return False, False

    if parts[0] == "pbkdf2_sha256" and len(parts) == 3:
        _, salt_str, expected_hex = parts
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_str.encode("utf-8"), 120_000)
        ok = hmac.compare_digest(dk.hex(), expected_hex)
        return ok, ok  # Legacy PBKDF2 should be upgraded transparently to scrypt on login

    return False, False


def validate_password_complexity(password: str) -> tuple[bool, str | None]:
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if len(password) > 128:
        return False, "Password must not exceed 128 characters."
    common = {"password", "12345678", "qwerty123", "admin123", "rovanta123"}
    if password.lower() in common:
        return False, "Password is too common. Choose a stronger passphrase."
    has_letter = any(c.isalpha() for c in password)
    has_digit = any(c.isdigit() for c in password)
    if not (has_letter and has_digit):
        return False, "Password must include at least one letter and one number."
    return True, None


# ==============================================================================
# 2. AUTHENTICATED ENCRYPTION AT REST (HKDF-SHA256 + CTR-PRF + HMAC-SHA256)
# ==============================================================================

_ENC_PREFIX = "enc:v1:"
_FILE_MAGIC = b"RVENC1"


def _derive_subkeys(context: str = "rovanta-pii-v1") -> tuple[bytes, bytes]:
    master = f"{settings.jwt_secret}:{settings.chat_secret_key}".encode("utf-8")
    enc_key = hmac.new(master, f"enc:{context}".encode("utf-8"), hashlib.sha256).digest()
    mac_key = hmac.new(master, f"mac:{context}".encode("utf-8"), hashlib.sha256).digest()
    return enc_key, mac_key


def _ctr_xor(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    """Deterministic SHA-256 CTR PRF stream XOR (chunked for fast multi-MB files)."""
    out = bytearray(len(data))
    total = len(data)
    counter = 0
    offset = 0
    while offset < total:
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(8, "big")).digest()
        chunk_len = min(32, total - offset)
        for i in range(chunk_len):
            out[offset + i] = data[offset + i] ^ block[i]
        offset += chunk_len
        counter += 1
    return bytes(out)


def encrypt_pii(plaintext: str | None, aad: str = "pii") -> str | None:
    """Encrypt sensitive string field (NIDA, Licence, TIN) with Encrypt-then-MAC."""
    if plaintext is None:
        return None
    val = plaintext.strip()
    if not val:
        return None
    if val.startswith(_ENC_PREFIX):
        return val
    enc_key, mac_key = _derive_subkeys("rovanta-pii-v1")
    nonce = secrets.token_bytes(16)
    ct = _ctr_xor(val.encode("utf-8"), enc_key, nonce)
    tag = hmac.new(mac_key, b"v1|" + aad.encode("utf-8") + b"|" + nonce + ct, hashlib.sha256).digest()
    blob = base64.urlsafe_b64encode(nonce + tag + ct).decode("ascii")
    return f"{_ENC_PREFIX}{blob}"


def decrypt_pii(stored: str | None, aad: str = "pii") -> str | None:
    """Decrypt enc:v1: field or transparently return legacy plaintext value."""
    if stored is None:
        return None
    if not stored.startswith(_ENC_PREFIX):
        return stored
    try:
        raw = base64.urlsafe_b64decode(stored[len(_ENC_PREFIX) :].encode("ascii"))
        if len(raw) < 48:
            return stored
        nonce = raw[:16]
        tag = raw[16:48]
        ct = raw[48:]
        enc_key, mac_key = _derive_subkeys("rovanta-pii-v1")
        expected = hmac.new(
            mac_key, b"v1|" + aad.encode("utf-8") + b"|" + nonce + ct, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(tag, expected):
            return "[DECRYPTION_INTEGRITY_ERROR]"
        return _ctr_xor(ct, enc_key, nonce).decode("utf-8")
    except Exception:
        return stored


def encrypt_file_bytes(data: bytes, aad: str = "kyc_file") -> bytes:
    """Encrypt private KYC / verification document image or PDF bytes before writing to disk."""
    if data.startswith(_FILE_MAGIC):
        return data
    enc_key, mac_key = _derive_subkeys("rovanta-file-v1")
    nonce = secrets.token_bytes(16)
    ct = _ctr_xor(data, enc_key, nonce)
    tag = hmac.new(
        mac_key, _FILE_MAGIC + aad.encode("utf-8") + b"|" + nonce + ct, hashlib.sha256
    ).digest()
    return _FILE_MAGIC + nonce + tag + ct


def decrypt_file_bytes(blob: bytes, aad: str = "kyc_file") -> bytes:
    """Decrypt RVENC1 file bytes, or return legacy unencrypted bytes transparently."""
    if not blob.startswith(_FILE_MAGIC):
        return blob
    if len(blob) < len(_FILE_MAGIC) + 48:
        raise ValueError("Corrupted encrypted verification file")
    start = len(_FILE_MAGIC)
    nonce = blob[start : start + 16]
    tag = blob[start + 16 : start + 48]
    ct = blob[start + 48 :]
    enc_key, mac_key = _derive_subkeys("rovanta-file-v1")
    expected = hmac.new(
        mac_key, _FILE_MAGIC + aad.encode("utf-8") + b"|" + nonce + ct, hashlib.sha256
    ).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("File integrity verification failed (possible tampering)")
    return _ctr_xor(ct, enc_key, nonce)


def mask_sensitive(value: str | None) -> str | None:
    """Mask PII (NIDA / Driving Licence / TIN) for real-time event streams & low-privilege views."""
    if not value:
        return None
    v = decrypt_pii(value) or ""
    if len(v) <= 6:
        return "*" * len(v)
    return f"{v[:4]}{'•' * max(4, len(v) - 6)}{v[-2:]}"


# ==============================================================================
# 3. XSS SANITIZATION, SSRF PROTECTION & ATTACK SIGNATURE DETECTION
# ==============================================================================

_SCRIPT_TAG_RE = re.compile(r"<\s*(script|iframe|object|embed|style|svg|math)[^>]*>.*?<\s*/\s*\1\s*>", re.I | re.S)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_JS_URI_RE = re.compile(r"(javascript|vbscript|data:text/html)\s*:", re.I)
_EVENT_HANDLER_RE = re.compile(r"\bon[a-z]+\s*=", re.I)

_SQLI_PATTERNS = [
    re.compile(r"(\bunion\b\s+\bselect\b|\bdrop\b\s+\btable\b|\binsert\b\s+\binto\b|\bdelete\b\s+\bfrom\b)", re.I),
    re.compile(r"('|\")\s*(or|and)\s+('?\d+'?\s*=\s*'?\d+'?|true)", re.I),
    re.compile(r"(--|/\*|\*/|;\s*exec\b|\bxp_cmdshell\b)", re.I),
]
_XSS_PATTERNS = [
    re.compile(r"<\s*script\b", re.I),
    re.compile(r"javascript\s*:", re.I),
    re.compile(r"\bon(error|load|click|mouseover|focus)\s*=", re.I),
    re.compile(r"<\s*(iframe|svg|img)[^>]+on\w+\s*=", re.I),
]
_TRAVERSAL_PATTERNS = [
    re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e\\|/etc/passwd|/proc/self)", re.I),
]
_SSRF_PATTERNS = [
    re.compile(r"(169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\])", re.I),
]


def sanitize_text(value: str | None, max_len: int | None = None) -> str | None:
    """Strip dangerous HTML/script payloads and control bytes to prevent Stored/Reflected XSS."""
    if value is None:
        return None
    cleaned = value.replace("\x00", "")
    cleaned = _SCRIPT_TAG_RE.sub("", cleaned)
    cleaned = _HTML_TAG_RE.sub("", cleaned)
    cleaned = _JS_URI_RE.sub("", cleaned)
    cleaned = _EVENT_HANDLER_RE.sub("", cleaned)
    cleaned = cleaned.strip()
    if max_len is not None:
        cleaned = cleaned[:max_len]
    return cleaned


def detect_attack_signature(text: str) -> tuple[str, str] | None:
    """Return (threat_type, severity) if suspicious OWASP attack signature is detected."""
    if not text:
        return None
    for pat in _SQLI_PATTERNS:
        if pat.search(text):
            return ("SQLI_PROBE", "HIGH")
    for pat in _XSS_PATTERNS:
        if pat.search(text):
            return ("XSS_ATTEMPT", "HIGH")
    for pat in _TRAVERSAL_PATTERNS:
        if pat.search(text):
            return ("PATH_TRAVERSAL", "HIGH")
    for pat in _SSRF_PATTERNS:
        if pat.search(text):
            return ("SSRF_PROBE", "CRITICAL")
    return None


def validate_safe_url(url: str | None, allow_relative: bool = True) -> tuple[bool, str | None]:
    """
    SSRF-hardened URL validator.
    Blocks internal/private/loopback/cloud-metadata hosts and dangerous URI schemes.
    """
    if not url or not url.strip():
        return True, None
    raw = url.strip()
    if allow_relative and raw.startswith("/") and not raw.startswith("//"):
        if ".." in raw or "\x00" in raw:
            return False, "Relative path contains invalid traversal characters."
        return True, None

    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"Disallowed URL scheme '{parsed.scheme}'. Only HTTP(S) is allowed."
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "URL is missing a valid hostname."
    if host in ("localhost", "metadata.google.internal", "metadata"):
        return False, "Access to internal or metadata hostnames is blocked (SSRF defense)."

    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False, "Access to private, loopback, or link-local IP ranges is blocked (SSRF defense)."
    except ValueError:
        pass

    return True, None


# ==============================================================================
# 4. RBAC + ABAC + DAC ACCESS CONTROL POLICY ENGINE
# ==============================================================================

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "super_admin": {
        "admin:overview",
        "admin:users:read",
        "admin:users:write",
        "admin:roles:assign",
        "admin:verifications:read",
        "admin:verifications:review",
        "admin:vehicles:manage",
        "admin:bookings:dispute",
        "admin:support:manage",
        "admin:support:assign",
        "admin:analytics:read",
        "admin:reports:generate",
        "admin:security:read",
        "admin:security:manage",
        "admin:terms:manage",
        "admin:settings:write",
        "admin:audit:read",
        "admin:broadcast:send",
        "pii:decrypt",
    },
    "compliance_officer": {
        "admin:overview",
        "admin:users:read",
        "admin:verifications:read",
        "admin:verifications:review",
        "admin:vehicles:manage",
        "admin:analytics:read",
        "admin:reports:generate",
        "admin:terms:manage",
        "admin:audit:read",
        "pii:decrypt",
    },
    "support_agent": {
        "support:portal",
        "support:tickets:read",
        "support:tickets:reply",
        "support:tickets:resolve",
        "admin:users:read_masked",
    },
    "finance_auditor": {
        "admin:overview",
        "admin:bookings:dispute",
        "admin:analytics:read",
        "admin:reports:generate",
        "admin:audit:read",
    },
    "user": set(),
}


def effective_staff_role(user: Any) -> str:
    role = getattr(user, "staff_role", None) or "user"
    if getattr(user, "is_admin", False) and role == "user":
        return "super_admin"
    return role


def has_rbac_permission(user: Any, permission: str) -> bool:
    role = effective_staff_role(user)
    if role == "super_admin" or getattr(user, "is_admin", False):
        return True
    perms = ROLE_PERMISSIONS.get(role, set())
    custom_perms = set(getattr(user, "custom_permissions", None) or [])
    return permission in perms or permission in custom_perms


def evaluate_abac_policy(
    user: Any,
    action: str,
    resource_attrs: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """
    Attribute-Based Access Control (ABAC):
    Evaluates Subject attributes + Resource attributes + Action constraints.
    """
    resource_attrs = resource_attrs or {}
    # Subject check: suspended accounts cannot perform privileged/sensitive actions
    if getattr(user, "verification_status", "") == "SUSPENDED" and not getattr(user, "is_admin", False):
        return False, "ABAC_DENY: Suspended account is blocked from sensitive operations."

    # Resource sensitivity check for PII decryption / KYC image viewing
    sensitivity = resource_attrs.get("sensitivity", "standard")
    owner_id = str(resource_attrs.get("owner_id") or "")
    assigned_agent_id = str(resource_attrs.get("assigned_agent_id") or "")
    uid = str(getattr(user, "id", ""))

    if sensitivity == "restricted_pii":
        if uid and uid == owner_id:
            return True, "DAC_ALLOW: Resource owner access."
        if has_rbac_permission(user, "pii:decrypt"):
            return True, "RBAC_ABAC_ALLOW: Authorized compliance/admin PII clearance."
        return False, "ABAC_DENY: Insufficient clearance for restricted PII resource."

    if action.startswith("support:"):
        if uid and (uid == owner_id or uid == assigned_agent_id):
            return True, "DAC_ALLOW: Ticket owner or assigned support agent."
        if has_rbac_permission(user, "support:portal") or has_rbac_permission(user, "admin:support:manage"):
            return True, "RBAC_ALLOW: Support staff clearance."
        return False, "ABAC_DENY: Support staff or ticket owner privileges required."

    if has_rbac_permission(user, action):
        return True, "RBAC_ALLOW"

    return False, f"RBAC_ABAC_DENY: Missing permission '{action}'."


def check_dac_access(
    user: Any,
    owner_id: str,
    allowed_user_ids: set[str] | None = None,
    privileged_permission: str = "pii:decrypt",
) -> bool:
    """Discretionary Access Control (DAC): Owner, explicitly shared users, or authorized staff."""
    uid = str(getattr(user, "id", ""))
    if uid == str(owner_id):
        return True
    if allowed_user_ids and uid in {str(x) for x in allowed_user_ids}:
        return True
    return has_rbac_permission(user, privileged_permission)


# ==============================================================================
# 5. EPHEMERAL REAL-TIME STREAM & DOCUMENT TICKETS (Zero JWT-in-URL Leakage)
# ==============================================================================

_TICKET_PREFIX = "rovanta:rt_ticket:"
_LOCAL_TICKETS: dict[str, tuple[float, dict[str, Any]]] = {}


async def issue_ephemeral_ticket(
    user_id: str,
    scope: str,
    resource_id: str | None = None,
    ttl_seconds: int = 90,
    single_use: bool = False,
) -> dict[str, Any]:
    """
    Issue a short-lived, cryptographically random scoped ticket so browsers never pass
    long-lived JWT session tokens in URL query parameters for SSE or protected image tags.
    """
    ticket = secrets.token_urlsafe(32)
    payload = {
        "user_id": str(user_id),
        "scope": scope,
        "resource_id": str(resource_id) if resource_id else None,
        "single_use": single_use,
        "exp": int(time.time()) + ttl_seconds,
    }
    try:
        await redis_client.set(f"{_TICKET_PREFIX}{ticket}", json.dumps(payload), ex=ttl_seconds)
    except Exception:
        _LOCAL_TICKETS[ticket] = (time.time() + ttl_seconds, payload)
    return {"ticket": ticket, "expires_in": ttl_seconds, "scope": scope}


async def validate_ephemeral_ticket(
    ticket: str,
    expected_scope: str,
    expected_resource_id: str | None = None,
) -> dict[str, Any] | None:
    if not ticket or len(ticket) < 20:
        return None
    raw: str | None = None
    used_redis = False
    try:
        raw = await redis_client.get(f"{_TICKET_PREFIX}{ticket}")
        used_redis = True
    except Exception:
        used_redis = False

    data: dict[str, Any] | None = None
    if used_redis and raw:
        try:
            data = json.loads(raw)
        except Exception:
            return None
    else:
        entry = _LOCAL_TICKETS.get(ticket)
        if entry and entry[0] > time.time():
            data = entry[1]
        elif entry:
            _LOCAL_TICKETS.pop(ticket, None)

    if not data:
        return None
    if data.get("scope") != expected_scope:
        return None
    if expected_resource_id and data.get("resource_id") and data.get("resource_id") != str(expected_resource_id):
        return None
    if int(data.get("exp", 0)) < int(time.time()):
        return None

    if data.get("single_use"):
        try:
            await redis_client.delete(f"{_TICKET_PREFIX}{ticket}")
        except Exception:
            pass
        _LOCAL_TICKETS.pop(ticket, None)

    return data


# ==============================================================================
# 6. TANZANIA NIDA FORMAT VALIDATION, ANTI-FRAUD FINGERPRINT & MALWARE SCANNER
# ==============================================================================

_NIDA_REGEX = re.compile(r"^(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])-\d{5}-\d{5}-\d{2}$")


def format_tanzania_nida(raw: str) -> str:
    """Format 20 digits into official Tanzania NIDA structure: YYYYMMDD-XXXXX-XXXXX-XX."""
    digits = re.sub(r"\D", "", raw or "")
    if len(digits) == 20:
        return f"{digits[:8]}-{digits[8:13]}-{digits[13:18]}-{digits[18:20]}"
    return (raw or "").strip().upper()


def validate_tanzania_nida(raw: str) -> tuple[bool, str, str | None]:
    """
    Validate official Tanzania NIDA number format: YYYYMMDD-XXXXX-XXXXX-XX
    (e.g. 20030228-15129-00001-10) including calendar date sanity check.
    Returns (is_valid, formatted_value, error_message).
    """
    formatted = format_tanzania_nida(raw)
    if not _NIDA_REGEX.match(formatted):
        return (
            False,
            formatted,
            "Invalid NIDA number format. Expected YYYYMMDD-XXXXX-XXXXX-XX (example: 20030228-15129-00001-10).",
        )
    from datetime import date as _date

    y = int(formatted[0:4])
    m = int(formatted[4:6])
    d = int(formatted[6:8])
    try:
        dob = _date(y, m, d)
        if dob > _date.today() or y < 1915:
            return False, formatted, "NIDA birth date prefix is out of valid range."
    except ValueError:
        return False, formatted, "NIDA birth date prefix (YYYYMMDD) is not a valid calendar date."
    return True, formatted, None


def hmac_document_fingerprint(doc_type: str, doc_number: str) -> str:
    """Keyed HMAC-SHA256 fingerprint for anti-fraud duplicate document detection without exposing raw PII."""
    _, mac_key = _derive_subkeys("rovanta-doc-fingerprint-v1")
    normalized = re.sub(r"[^A-Z0-9]", "", (doc_number or "").upper())
    msg = f"{doc_type.strip().lower()}|{normalized}".encode("utf-8")
    return hmac.new(mac_key, msg, hashlib.sha256).hexdigest()


_MALWARE_HEAD_SIGNATURES = (
    b"MZ",          # Windows PE / EXE / DLL
    b"\x7fELF",     # Linux ELF executable
    b"\xca\xfe\xba\xbe",  # Mach-O / Java class
    b"#!/",         # Shell / script shebang
    b"<?php",       # PHP script
)
_MALWARE_CONTENT_PATTERNS = (
    b"<script",
    b"javascript:",
    b"<?php",
    b"eval(",
    b"powershell",
)
_PDF_ACTIVE_PATTERNS = (
    b"/JavaScript",
    b"/Launch",
    b"/EmbeddedFile",
)


def scan_upload_for_threats(data: bytes, ext: str) -> tuple[bool, str | None]:
    """
    Static malware & polyglot payload scanner for identity document uploads.
    Rejects executables, embedded scripts, and active-content PDFs.
    """
    if not data:
        return False, "Uploaded file is empty."
    if len(data) < 512:
        return False, "Document file is too small or unreadable. Please upload a clear photo."
    head = data[:64]
    for sig in _MALWARE_HEAD_SIGNATURES:
        if head.startswith(sig):
            return False, "Executable or script files are strictly prohibited."

    sample = data[:131072].lower()  # inspect first 128 KB for embedded scripts
    for pat in _MALWARE_CONTENT_PATTERNS:
        if pat in sample:
            return False, "Suspicious active script payload detected in uploaded file."

    if ext == ".pdf":
        for pat in _PDF_ACTIVE_PATTERNS:
            if pat in data:
                return False, "PDF contains active scripts or embedded payloads and was rejected for security."

    return True, None
