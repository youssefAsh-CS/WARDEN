"""Allowlisted ECS subset. Free text, credentials and captured content never persist."""
import hashlib
import hmac
import ipaddress
import json
import re
from datetime import datetime, timezone
from itertools import islice
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator
from .behavior import MANIFEST, TOKENS, actor_key, command_signals, decoy_user_key, session_credentials, source_key

MAX_LINE = 65536
EVENTS = {
    "cowrie.session.connect": ("network", "start", "unknown"),
    "cowrie.session.closed": ("network", "end", "unknown"),
    "cowrie.login.failed": ("authentication", "denied", "failure"),
    "cowrie.login.success": ("authentication", "start", "success"),
    "cowrie.command.input": ("process", "info", "unknown"),
    "cowrie.command.failed": ("process", "info", "failure"),
    "cowrie.session.file_download": ("file", "creation", "unknown"),
    "cowrie.session.file_upload": ("file", "creation", "unknown"),
    "cowrie.client.version": ("network", "info", "unknown"),
    "cowrie.client.kex": ("network", "info", "unknown"),
    "warden.honeytoken.access": ("intrusion_detection", "access", "success"),
    "warden.honeytoken.read": ("intrusion_detection", "access", "success"),
    "warden.profile.snapshot": ("configuration", "change", "success"),
}
DISCOVERY = {"whoami", "id", "uname", "ls", "pwd", "hostname", "ps", "cat"}
DOWNLOAD = {"wget", "curl", "tftp", "ftp", "scp"}
CREDENTIAL_USER = re.compile(r'(?:\b|(?<!\w)-[ul])((?:demo_backup|fictional_db|fictional_svc)_[0-9a-f]{6})\b')
# Also recognize MySQL's attached -pPASSWORD syntax without hashing the option prefix.
CREDENTIAL_PASS = re.compile(r'(?:\b|(?<!\w)-p)(FICTIONAL-(?:BK|DB|SVC)-[0-9A-F]{12})\b')


def nonce_digest(nonce: str) -> str:
    return hashlib.sha256(('snapshot-nonce\0' + nonce).encode('utf-8')).hexdigest()


class RawEvent(BaseModel):
    model_config = ConfigDict(extra="ignore", strict=True)
    eventid: str = Field(min_length=1, max_length=128)
    timestamp: str = Field(min_length=10, max_length=64)
    session: str | None = Field(default=None, max_length=256)
    src_ip: str | None = Field(default=None, max_length=64)
    dst_ip: str | None = Field(default=None, max_length=64)
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    username: str | None = Field(default=None, max_length=512)
    input: str | None = Field(default=None, max_length=32768)

    @field_validator("timestamp")
    @classmethod
    def valid_time(cls, value):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("Timezone required")
        return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def valid_ip(cls, value):
        return str(ipaddress.ip_address(value)) if value is not None else None


def pseudonym(key: bytes, value: str) -> str:
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def normalize(raw: dict[str, Any], key: bytes, synthetic: bool = False) -> dict:
    # Hash canonical input before redaction; otherwise distinct password attempts collapse.
    canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if len(canonical.encode("utf-8")) > MAX_LINE:
        raise ValueError("Event too large")
    item = RawEvent.model_validate(raw)
    event_id = pseudonym(key, ("synthetic:" if synthetic else "live:") + canonical)
    code = item.eventid if item.eventid in EVENTS else "cowrie.other"
    category, kind, outcome = EVENTS.get(code, ("network", "info", "unknown"))
    now = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    result = {
        "@timestamp": item.timestamp,
        "ecs": {"version": "8.17.0"},
        "event": {"id": event_id, "kind": "alert" if code.startswith("warden.") else "event",
                  "category": [category], "type": [kind], "action": code,
                  "outcome": outcome, "dataset": "warden.honeypot", "module": "cowrie",
                  "created": now, "ingested": now},
        "observer": {"name": "cowrie-lab", "product": "Cowrie", "type": "honeypot"},
        "network": {"transport": "tcp", "protocol": "ssh"},
        "tags": ["untrusted", "redacted", "synthetic" if synthetic else "live"],
        "warden": {"synthetic": synthetic, "redaction": "allowlist-v1"},
    }
    if item.session:
        result["warden"]["session_id"] = pseudonym(key, ("synthetic:" if synthetic else "live:") + item.session)
    for name in ("source", "destination"):
        ip, port = ((item.src_ip, item.src_port) if name == "source" else (item.dst_ip, item.dst_port))
        if ip is not None:
            result[name] = {"ip": ip}
            if port is not None:
                result[name]["port"] = port
    if item.username:
        result["user"] = {"id": pseudonym(key, item.username), "name": "[REDACTED]"}
        if item.src_ip:
            result['warden']['actor_key'] = actor_key(item.src_ip, item.username)
    if item.src_ip:
        result['warden']['source_key'] = source_key(item.src_ip)
    if code in {'cowrie.login.failed', 'cowrie.login.success'}:
        password = raw.get('password')
        result['warden']['_observed_credentials'] = dict(
            via='login',
            user_hmacs=[pseudonym(key, 'cred-user:' + item.username)] if item.username else [],
            pass_hmacs=[pseudonym(key, 'cred-pass:' + password)] if isinstance(password, str) and 0 < len(password) <= 512 else [],
        )
    if item.input is not None and code in {"cowrie.command.input", "cowrie.command.failed"}:
        words = item.input.strip().split(maxsplit=1)
        command = words[0].rsplit("/", 1)[-1] if words else ""
        result["process"] = {"name": command if command in DISCOVERY | DOWNLOAD | {"echo", "exit"} else "other"}
        result["warden"]["command_class"] = ("discovery" if command in DISCOVERY else
                                               "download" if command in DOWNLOAD else "other")
        signals, attempts = command_signals(item.input)
        result['warden']['behavior_evidence'] = signals
        result['warden']['honeytoken_attempts'] = attempts
        user_hmacs = [pseudonym(key, 'cred-user:' + match[1])
                      for match in islice(CREDENTIAL_USER.finditer(item.input), 16)]
        pass_hmacs = [pseudonym(key, 'cred-pass:' + match[1])
                      for match in islice(CREDENTIAL_PASS.finditer(item.input), 16)]
        if user_hmacs or pass_hmacs:
            result['warden']['_observed_credentials'] = dict(via='command', user_hmacs=user_hmacs, pass_hmacs=pass_hmacs)
    if code == 'warden.honeytoken.read':
        if raw.get('token_id') not in TOKENS or raw.get('interaction') != 'read_confirmed':
            raise ValueError('Invalid honeytoken observation')
        result['warden'].update(honeytoken_id=raw['token_id'], interaction='read_confirmed')
    if code == 'warden.profile.snapshot':
        if raw.get('profile') not in MANIFEST['profiles'] or raw.get('application_status') not in {'applied_pending_verification', 'failed', 'baseline'}:
            raise ValueError('Invalid profile snapshot')
        nonce = raw.get('nonce', '')
        digest = raw.get('manifest_hash', '')
        if not isinstance(nonce, str) or len(nonce) != 32 or any(x not in '0123456789abcdef' for x in nonce):
            raise ValueError('Invalid snapshot nonce')
        if not isinstance(digest, str) or len(digest) != 64 or any(x not in '0123456789abcdef' for x in digest):
            raise ValueError('Invalid manifest digest')
        decision_id = raw.get('decision_id')
        if decision_id is not None and (type(decision_id) is not int or decision_id < 1):
            raise ValueError('Invalid decision ID')
        result['warden'].update(profile=raw['profile'], application_status=raw['application_status'],
                                nonce_digest=nonce_digest(nonce), manifest_hash=digest, decision_id=decision_id)
        if raw['application_status'] == 'applied_pending_verification':
            result['warden']['_issued_credentials'] = [
                dict(token_id=cred['token_id'], user_hmac=pseudonym(key, 'cred-user:' + cred['username']),
                     pass_hmac=pseudonym(key, 'cred-pass:' + cred['password']),
                     decoy_user_key=decoy_user_key(cred['username']))
                for cred in session_credentials(raw['profile'], nonce)
            ]
    return result


def parse_line(line: bytes, key: bytes, synthetic: bool = False) -> dict:
    if len(line) > MAX_LINE:
        raise ValueError("Line too large")
    raw = json.loads(line)
    if not isinstance(raw, dict):
        raise ValueError("Expected object")
    return normalize(raw, key, synthetic)
