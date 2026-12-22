#!/usr/bin/env python3
"""Operator offline CLI and cryptographic helpers for encrypted VPN subscription manifests."""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import hmac
import json
import os
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit, urlunsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

LEGACY_URL_SALT = b"tgvpn-apk-salt-v1"
LEGACY_URL_INFO = b"tgvpn-legacy-url-v1"
SLOT_ID_INFO = b"tgvpn-slot-id-v1"
SLOT_ENC_INFO = b"tgvpn-slot-enc-v1"
MANIFEST_SIG_PREFIX = "tgvpn-manifest-v1"
INVITE_PREFIX = "tgvpn://v1/"
DEFAULT_REFRESH_SEC = 21600
DEFAULT_STATE_PATH = "sub-admin.secret.json"


def base64url_nopad(data: bytes) -> str:
    """Encode bytes as URL-safe Base64 without '=' padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def canonicalize_legacy_url(url: str) -> str:
    """Canonicalize a legacy subscription URL to raw_path + optional ?raw_query."""
    if not isinstance(url, str):
        raise ValueError("URL must be a string")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("URL must not be empty")
    if "#" in cleaned:
        cleaned = cleaned.split("#", 1)[0]

    parsed = urlsplit(cleaned)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"Invalid URL (missing scheme or host): {url!r}")

    raw_path = parsed.path if parsed.path else "/"
    if len(raw_path) > 1 and raw_path.endswith("/"):
        raw_path = raw_path[:-1]

    raw_query = parsed.query
    return raw_path + ("?" + raw_query if raw_query else "")


def derive_legacy_client_secret(url: str) -> bytes:
    """Derive deterministic 32-byte client secret from a legacy subscription URL."""
    canonical = canonicalize_legacy_url(url).encode("utf-8")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=LEGACY_URL_SALT,
        info=LEGACY_URL_INFO,
    ).derive(canonical)


def encode_invite_link(client_secret: bytes, sub_url: str, mirrors: list[str]) -> str:
    """Encode a tgvpn://v1/... invite link from client_secret, initial URL, and mirrors."""
    if len(client_secret) != 32:
        raise ValueError("client_secret must be exactly 32 bytes")
    payload = {
        "k": base64url_nopad(client_secret),
        "u": sub_url,
        "m": list(mirrors),
    }
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return INVITE_PREFIX + base64url_nopad(raw)


def derive_slot_id(client_secret: bytes) -> str:
    """Derive 16-char lowercase hex slot ID via HMAC-SHA256."""
    if len(client_secret) != 32:
        raise ValueError("client_secret must be exactly 32 bytes")
    return hmac.new(client_secret, SLOT_ID_INFO, hashlib.sha256).hexdigest()[:16]


def derive_slot_key(client_secret: bytes, manifest_salt_16b: bytes) -> bytes:
    """Derive 32-byte AES-256-GCM slot key via HKDF-SHA256."""
    if len(client_secret) != 32:
        raise ValueError("client_secret must be exactly 32 bytes")
    if len(manifest_salt_16b) != 16:
        raise ValueError("manifest_salt_16b must be exactly 16 bytes")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=manifest_salt_16b,
        info=SLOT_ENC_INFO,
    ).derive(client_secret)


def encrypt_slot(
    slot_key: bytes,
    slot_id: str,
    version: int,
    status: str,
    sub_urls: list[str],
    mirrors: list[str],
    refresh_sec: int = DEFAULT_REFRESH_SEC,
    nonce: bytes | None = None,
) -> str:
    """Encrypt one client slot using AES-256-GCM and return standard Base64(nonce || ct || tag)."""
    if len(slot_key) != 32:
        raise ValueError("slot_key must be exactly 32 bytes")
    if status not in ("active", "revoked"):
        raise ValueError(f"Unsupported slot status: {status!r}")
    exported_urls = [] if status == "revoked" else list(sub_urls)
    payload = {
        "status": status,
        "sub_urls": exported_urls,
        "mirrors": list(mirrors),
        "refresh_sec": int(refresh_sec),
    }
    plaintext = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    aad = f"v{version}|{slot_id}".encode("utf-8")
    used_nonce = os.urandom(12) if nonce is None else nonce
    if len(used_nonce) != 12:
        raise ValueError("nonce must be exactly 12 bytes")
    ct_and_tag = AESGCM(slot_key).encrypt(used_nonce, plaintext, aad)
    return base64.b64encode(used_nonce + ct_and_tag).decode("ascii")


def decrypt_slot(
    slot_b64: str,
    client_secret: bytes,
    manifest_salt_16b: bytes,
    version: int,
) -> dict[str, Any]:
    """Decrypt and parse a Base64-encoded slot using the client secret and manifest metadata."""
    slot_id = derive_slot_id(client_secret)
    slot_key = derive_slot_key(client_secret, manifest_salt_16b)
    raw = base64.b64decode(slot_b64)
    if len(raw) < 28:
        raise ValueError("Encrypted slot payload too short")
    nonce, ct_and_tag = raw[:12], raw[12:]
    aad = f"v{version}|{slot_id}".encode("utf-8")
    plaintext = AESGCM(slot_key).decrypt(nonce, ct_and_tag, aad)
    return json.loads(plaintext.decode("utf-8"))


def generate_ed25519_keypair(seed_32b: bytes | None = None) -> tuple[str, str]:
    """Generate (or derive from 32-byte seed) an Ed25519 keypair as (priv_hex, pub_hex)."""
    if seed_32b is None:
        priv = Ed25519PrivateKey.generate()
    else:
        if len(seed_32b) != 32:
            raise ValueError("Ed25519 seed must be exactly 32 bytes")
        priv = Ed25519PrivateKey.from_private_bytes(seed_32b)
    priv_hex = priv.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    ).hex()
    pub_hex = priv.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    ).hex()
    return priv_hex, pub_hex


def build_canonical_manifest_message(
    version: int,
    iat: int,
    exp: int,
    manifest_salt_b64: str,
    mirrors: list[str],
    slots: dict[str, str],
) -> bytes:
    """Build the canonical UTF-8 message signed by Ed25519."""
    sorted_mirrors = ",".join(sorted(mirrors))
    sorted_slots = "\n".join(f"{k}:{slots[k]}" for k in sorted(slots.keys()))
    msg = (
        f"{MANIFEST_SIG_PREFIX}\n"
        f"{version}\n"
        f"{iat}\n"
        f"{exp}\n"
        f"{manifest_salt_b64}\n"
        f"{sorted_mirrors}\n"
        f"{sorted_slots}"
    )
    return msg.encode("utf-8")


def sign_manifest(
    ed25519_private_hex: str,
    version: int,
    iat: int,
    exp: int,
    manifest_salt_16b: bytes,
    mirrors: list[str],
    slots: dict[str, str],
) -> dict[str, Any]:
    """Assemble and Ed25519-sign a manifest dictionary."""
    if len(manifest_salt_16b) != 16:
        raise ValueError("manifest_salt_16b must be exactly 16 bytes")
    manifest_salt_b64 = base64.b64encode(manifest_salt_16b).decode("ascii")
    canonical_msg = build_canonical_manifest_message(
        version=version,
        iat=iat,
        exp=exp,
        manifest_salt_b64=manifest_salt_b64,
        mirrors=mirrors,
        slots=slots,
    )
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(ed25519_private_hex))
    sig = base64.b64encode(priv.sign(canonical_msg)).decode("ascii")
    return {
        "v": version,
        "iat": iat,
        "exp": exp,
        "salt": manifest_salt_b64,
        "mirrors": list(mirrors),
        "slots": dict(slots),
        "sig": sig,
    }


def verify_manifest_signature(manifest: dict[str, Any], ed25519_public_hex: str) -> bool:
    """Verify a manifest's Ed25519 signature against the embedded public key."""
    try:
        canonical_msg = build_canonical_manifest_message(
            version=int(manifest["v"]),
            iat=int(manifest["iat"]),
            exp=int(manifest["exp"]),
            manifest_salt_b64=str(manifest["salt"]),
            mirrors=list(manifest["mirrors"]),
            slots=dict(manifest["slots"]),
        )
        sig_bytes = base64.b64decode(manifest["sig"], validate=True)
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(ed25519_public_hex))
        pub.verify(sig_bytes, canonical_msg)
        return True
    except (InvalidSignature, KeyError, TypeError, ValueError):
        return False


def _save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def _load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"State file not found: {path}")
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _replace_url_host(url: str, from_host: str, to_host: str) -> tuple[str, bool]:
    parsed = urlsplit(url)
    if not parsed.netloc:
        return url, False

    netloc = parsed.netloc
    userinfo = ""
    hostport = netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        userinfo += "@"

    from_has_port = ":" in from_host and not from_host.startswith("[")
    if from_has_port:
        if hostport.lower() != from_host.lower():
            return url, False
        new_hostport = to_host
    else:
        hostname = parsed.hostname or ""
        if hostname.lower() != from_host.lower():
            return url, False
        to_has_port = ":" in to_host and not to_host.startswith("[")
        if to_has_port or parsed.port is None:
            new_hostport = to_host
        else:
            new_hostport = f"{to_host}:{parsed.port}"

    updated = urlunsplit(
        (parsed.scheme, f"{userinfo}{new_hostport}", parsed.path, parsed.query, parsed.fragment)
    )
    return updated, True


def generate_test_vectors() -> dict[str, Any]:
    """Generate deterministic cross-language cryptographic test vectors."""
    ed_seed = hashlib.sha256(b"tgvpn-test-vector-ed25519-seed-v1").digest()
    priv_hex, pub_hex = generate_ed25519_keypair(ed_seed)

    manifest_salt = bytes.fromhex("00112233445566778899aabbccddeeff")
    version = 15
    iat = 1760000000
    exp = iat + 30 * 86400
    # Deliberately unsorted order in JSON to verify canonical sorting during signing.
    mirrors = [
        "https://mirror2.example.invalid/manifest.json",
        "https://mirror1.example.invalid/manifest.json",
    ]

    invite_secret = hashlib.sha256(b"tgvpn-test-vector-invite-secret-v1").digest()
    invite_initial_url = "https://panel.old.example/sub/InviteClientToken"
    invite_link = encode_invite_link(invite_secret, invite_initial_url, mirrors)
    invite_slot_id = derive_slot_id(invite_secret)
    invite_slot_key = derive_slot_key(invite_secret, manifest_salt)
    invite_nonce = bytes.fromhex("111111111111111111111111")
    invite_urls = [
        "https://panel.new.example/sub/InviteClientToken",
        "https://backup.new.example/sub/InviteClientToken",
    ]

    legacy_raw_url = "  https://Panel.Old.com:8443/sub/AbCd_123/?flag=xray#MyVPN "
    legacy_canonical = canonicalize_legacy_url(legacy_raw_url)
    legacy_secret = derive_legacy_client_secret(legacy_raw_url)
    legacy_slot_id = derive_slot_id(legacy_secret)
    legacy_slot_key = derive_slot_key(legacy_secret, manifest_salt)
    legacy_nonce = bytes.fromhex("222222222222222222222222")
    legacy_urls = ["https://panel.new.example:8443/sub/AbCd_123?flag=xray"]

    revoked_secret = hashlib.sha256(b"tgvpn-test-vector-revoked-secret-v1").digest()
    revoked_slot_id = derive_slot_id(revoked_secret)
    revoked_slot_key = derive_slot_key(revoked_secret, manifest_salt)
    revoked_nonce = bytes.fromhex("333333333333333333333333")

    slots = {
        invite_slot_id: encrypt_slot(
            slot_key=invite_slot_key,
            slot_id=invite_slot_id,
            version=version,
            status="active",
            sub_urls=invite_urls,
            mirrors=mirrors,
            refresh_sec=DEFAULT_REFRESH_SEC,
            nonce=invite_nonce,
        ),
        legacy_slot_id: encrypt_slot(
            slot_key=legacy_slot_key,
            slot_id=legacy_slot_id,
            version=version,
            status="active",
            sub_urls=legacy_urls,
            mirrors=mirrors,
            refresh_sec=DEFAULT_REFRESH_SEC,
            nonce=legacy_nonce,
        ),
        revoked_slot_id: encrypt_slot(
            slot_key=revoked_slot_key,
            slot_id=revoked_slot_id,
            version=version,
            status="revoked",
            sub_urls=[],
            mirrors=mirrors,
            refresh_sec=DEFAULT_REFRESH_SEC,
            nonce=revoked_nonce,
        ),
    }

    manifest_v15 = sign_manifest(
        ed25519_private_hex=priv_hex,
        version=version,
        iat=iat,
        exp=exp,
        manifest_salt_16b=manifest_salt,
        mirrors=mirrors,
        slots=slots,
    )
    canonical_msg = build_canonical_manifest_message(
        version=version,
        iat=iat,
        exp=exp,
        manifest_salt_b64=manifest_v15["salt"],
        mirrors=mirrors,
        slots=slots,
    ).decode("utf-8")

    tampered_manifest = copy.deepcopy(manifest_v15)
    tampered_manifest["mirrors"][0] = "https://evil.example.invalid/manifest.json"

    canonicalization_cases = [
        {
            "input": legacy_raw_url,
            "expected": legacy_canonical,
        },
        {
            "input": "https://panel.marzban.example:8443/sub/eyJhbGciOiJIUzI1NiJ9/",
            "expected": "/sub/eyJhbGciOiJIUzI1NiJ9",
        },
        {
            "input": "https://sub.remna.example/api/sub/AbCdEf_12345?format=clash#MyProfile",
            "expected": "/api/sub/AbCdEf_12345?format=clash",
        },
        {
            "input": "https://hid.example.net/secretPath/12345678-1234-1234-1234-1234567890ab/all.txt?name=Device1",
            "expected": "/secretPath/12345678-1234-1234-1234-1234567890ab/all.txt?name=Device1",
        },
        {
            "input": "https://v2b.example.org/api/v1/client/subscribe?token=deadbeef0123",
            "expected": "/api/v1/client/subscribe?token=deadbeef0123",
        },
        {
            "input": "https://xui.example.com:2096/sub/ClientName123#My%20VPN",
            "expected": "/sub/ClientName123",
        },
        {
            "input": "https://panel.example.com?token=abc",
            "expected": "/?token=abc",
        },
        {
            "input": "https://panel.example.com/",
            "expected": "/",
        },
    ]

    return {
        "ed25519_pubkey_hex": pub_hex,
        "canonicalization_cases": canonicalization_cases,
        "invite_client": {
            "client_secret_hex": invite_secret.hex(),
            "client_secret_b64url": base64url_nopad(invite_secret),
            "initial_sub_url": invite_initial_url,
            "mirrors": mirrors,
            "invite_link": invite_link,
            "slot_id": invite_slot_id,
            "slot_key_hex": invite_slot_key.hex(),
            "nonce_b64": base64.b64encode(invite_nonce).decode("ascii"),
            "expected_plaintext": {
                "status": "active",
                "sub_urls": invite_urls,
                "mirrors": mirrors,
                "refresh_sec": DEFAULT_REFRESH_SEC,
            },
        },
        "legacy_url_client": {
            "raw_url": legacy_raw_url,
            "canonical_url": legacy_canonical,
            "client_secret_hex": legacy_secret.hex(),
            "client_secret_b64url": base64url_nopad(legacy_secret),
            "slot_id": legacy_slot_id,
            "slot_key_hex": legacy_slot_key.hex(),
            "nonce_b64": base64.b64encode(legacy_nonce).decode("ascii"),
            "expected_plaintext": {
                "status": "active",
                "sub_urls": legacy_urls,
                "mirrors": mirrors,
                "refresh_sec": DEFAULT_REFRESH_SEC,
            },
        },
        "revoked_client": {
            "client_secret_hex": revoked_secret.hex(),
            "client_secret_b64url": base64url_nopad(revoked_secret),
            "slot_id": revoked_slot_id,
            "slot_key_hex": revoked_slot_key.hex(),
            "nonce_b64": base64.b64encode(revoked_nonce).decode("ascii"),
            "expected_plaintext": {
                "status": "revoked",
                "sub_urls": [],
                "mirrors": mirrors,
                "refresh_sec": DEFAULT_REFRESH_SEC,
            },
        },
        "manifest_v15_canonical_msg": canonical_msg,
        "manifest_v15": manifest_v15,
        "tampered_manifest": tampered_manifest,
    }


def _cmd_init(args: argparse.Namespace) -> int:
    state_path = Path(args.state)
    if state_path.exists() and not args.force:
        print(f"Error: state file already exists: {state_path} (pass --force to overwrite)", file=sys.stderr)
        return 1
    priv_hex, pub_hex = generate_ed25519_keypair()
    state = {
        "ed25519_private_hex": priv_hex,
        "ed25519_public_hex": pub_hex,
        "version": 0,
        "mirrors": list(args.mirror),
        "clients": {},
    }
    _save_state(state_path, state)
    print(pub_hex)
    return 0


def _cmd_issue(args: argparse.Namespace) -> int:
    state_path = Path(args.state)
    state = _load_state(state_path)
    if args.client in state["clients"]:
        print(f"Error: client already exists: {args.client}", file=sys.stderr)
        return 1

    client_secret = os.urandom(32)
    slot_id = derive_slot_id(client_secret)
    sub_urls = [args.sub_url, *args.backup_url]
    state["clients"][args.client] = {
        "name": args.client,
        "client_secret_hex": client_secret.hex(),
        "status": "active",
        "sub_urls": sub_urls,
        "source": "invite",
        "refresh_sec": DEFAULT_REFRESH_SEC,
    }
    _save_state(state_path, state)

    invite_link = encode_invite_link(client_secret, args.sub_url, state["mirrors"])
    print(f"#{slot_id[:6]}")
    print(invite_link)
    return 0


def _cmd_import_url(args: argparse.Namespace) -> int:
    state_path = Path(args.state)
    state = _load_state(state_path)
    if args.client in state["clients"]:
        print(f"Error: client already exists: {args.client}", file=sys.stderr)
        return 1

    parsed_canon = urlsplit(canonicalize_legacy_url(args.sub_url))
    token_candidates: list[str] = []
    path_segments = [seg for seg in parsed_canon.path.split("/") if seg]
    if path_segments:
        token_candidates.append(path_segments[-1])
    if parsed_canon.query:
        for vals in parse_qs(parsed_canon.query, keep_blank_values=True).values():
            token_candidates.extend(vals)
    token_segment = max(token_candidates, key=len) if token_candidates else ""
    if len(token_segment) < 16 or len(set(token_segment)) < 8:
        print(
            "WARNING: Legacy subscription URL token looks short or low-entropy "
            f"(len={len(token_segment)}, distinct={len(set(token_segment))}). "
            "Recommend using 'issue' (tgvpn://v1/...) for stronger entropy in public manifest.json.",
            file=sys.stderr,
        )

    client_secret = derive_legacy_client_secret(args.sub_url)
    slot_id = derive_slot_id(client_secret)
    sub_urls = [args.sub_url, *args.backup_url]
    state["clients"][args.client] = {
        "name": args.client,
        "client_secret_hex": client_secret.hex(),
        "status": "active",
        "sub_urls": sub_urls,
        "source": "legacy",
        "refresh_sec": DEFAULT_REFRESH_SEC,
    }
    _save_state(state_path, state)
    print(f"#{slot_id[:6]}")
    return 0


def _cmd_rotate_domain(args: argparse.Namespace) -> int:
    state_path = Path(args.state)
    state = _load_state(state_path)
    updated_clients = 0
    for client in state["clients"].values():
        if client["status"] != "active":
            continue
        new_urls = []
        changed = False
        for url in client["sub_urls"]:
            replaced, did_change = _replace_url_host(url, args.from_host, args.to_host)
            new_urls.append(replaced)
            changed = changed or did_change
        if changed:
            client["sub_urls"] = new_urls
            updated_clients += 1
    _save_state(state_path, state)
    print(f"Rotated domain for {updated_clients} active client(s)")
    return 0


def _cmd_set_url(args: argparse.Namespace) -> int:
    state_path = Path(args.state)
    state = _load_state(state_path)
    client = state["clients"].get(args.client)
    if client is None:
        print(f"Error: client not found: {args.client}", file=sys.stderr)
        return 1
    client["sub_urls"] = [args.sub_url, *args.backup_url]
    _save_state(state_path, state)
    slot_id = derive_slot_id(bytes.fromhex(client["client_secret_hex"]))
    print(f"Updated #{slot_id[:6]}")
    return 0


def _cmd_revoke(args: argparse.Namespace) -> int:
    state_path = Path(args.state)
    state = _load_state(state_path)
    client = state["clients"].get(args.client)
    if client is None:
        print(f"Error: client not found: {args.client}", file=sys.stderr)
        return 1
    client["status"] = "revoked"
    client["sub_urls"] = []
    _save_state(state_path, state)
    slot_id = derive_slot_id(bytes.fromhex(client["client_secret_hex"]))
    print(f"Revoked #{slot_id[:6]}")
    return 0


def _cmd_build_manifest(args: argparse.Namespace) -> int:
    state_path = Path(args.state)
    state = _load_state(state_path)
    if args.ttl_days <= 0:
        print("Error: --ttl-days must be positive", file=sys.stderr)
        return 1

    version = int(state["version"]) + 1
    state["version"] = version
    manifest_salt = os.urandom(16)
    iat = int(time.time())
    exp = iat + int(args.ttl_days) * 86400
    mirrors = list(state["mirrors"])

    slots: dict[str, str] = {}
    for client in state["clients"].values():
        secret = bytes.fromhex(client["client_secret_hex"])
        slot_id = derive_slot_id(secret)
        slot_key = derive_slot_key(secret, manifest_salt)
        slots[slot_id] = encrypt_slot(
            slot_key=slot_key,
            slot_id=slot_id,
            version=version,
            status=client["status"],
            sub_urls=client["sub_urls"],
            mirrors=mirrors,
            refresh_sec=int(client.get("refresh_sec", DEFAULT_REFRESH_SEC)),
        )

    manifest = sign_manifest(
        ed25519_private_hex=state["ed25519_private_hex"],
        version=version,
        iat=iat,
        exp=exp,
        manifest_salt_16b=manifest_salt,
        mirrors=mirrors,
        slots=slots,
    )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(manifest, fh, separators=(",", ":"), ensure_ascii=False)
        fh.write("\n")

    _save_state(state_path, state)
    print(f"Built manifest v{version} with {len(slots)} slot(s) -> {out_path}")
    return 0


def _cmd_dump_test_vectors(args: argparse.Namespace) -> int:
    vectors = generate_test_vectors()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(vectors, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    print(f"Wrote test vectors -> {out_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sub_admin.py",
        description="Offline operator CLI for Ed25519+AES-256-GCM subscription manifests",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Generate Ed25519 keypair and initialize state file")
    p_init.add_argument("--state", default=DEFAULT_STATE_PATH, help="State file path")
    p_init.add_argument("--mirror", action="append", default=[], help="Manifest mirror URL")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing state file")
    p_init.set_defaults(func=_cmd_init)

    p_issue = sub.add_parser("issue", help="Issue a new client secret and invite link")
    p_issue.add_argument("--state", default=DEFAULT_STATE_PATH, help="State file path")
    p_issue.add_argument("--client", required=True, help="Client identifier")
    p_issue.add_argument("--sub-url", required=True, help="Primary subscription URL")
    p_issue.add_argument("--backup-url", action="append", default=[], help="Backup URL")
    p_issue.set_defaults(func=_cmd_issue)

    p_import = sub.add_parser("import-url", help="Import an existing legacy subscription URL")
    p_import.add_argument("--state", default=DEFAULT_STATE_PATH, help="State file path")
    p_import.add_argument("--client", required=True, help="Client identifier")
    p_import.add_argument("--sub-url", required=True, help="Legacy subscription URL")
    p_import.add_argument("--backup-url", action="append", default=[], help="Backup URL")
    p_import.set_defaults(func=_cmd_import_url)

    p_rotate = sub.add_parser("rotate-domain", help="Rotate host across active client URLs")
    p_rotate.add_argument("--state", default=DEFAULT_STATE_PATH, help="State file path")
    p_rotate.add_argument("--from-host", required=True, help="Source hostname (or host:port)")
    p_rotate.add_argument("--to-host", required=True, help="Target hostname (or host:port)")
    p_rotate.set_defaults(func=_cmd_rotate_domain)

    p_set = sub.add_parser("set-url", help="Replace subscription URLs for one client")
    p_set.add_argument("--state", default=DEFAULT_STATE_PATH, help="State file path")
    p_set.add_argument("--client", required=True, help="Client identifier")
    p_set.add_argument("--sub-url", required=True, help="Primary subscription URL")
    p_set.add_argument("--backup-url", action="append", default=[], help="Backup URL")
    p_set.set_defaults(func=_cmd_set_url)

    p_revoke = sub.add_parser("revoke", help="Revoke a client and clear exported URLs")
    p_revoke.add_argument("--state", default=DEFAULT_STATE_PATH, help="State file path")
    p_revoke.add_argument("--client", required=True, help="Client identifier")
    p_revoke.set_defaults(func=_cmd_revoke)

    p_build = sub.add_parser("build-manifest", help="Encrypt slots and sign manifest.json")
    p_build.add_argument("--state", default=DEFAULT_STATE_PATH, help="State file path")
    p_build.add_argument("--out", required=True, help="Output manifest.json path")
    p_build.add_argument("--ttl-days", type=int, default=30, help="Manifest TTL in days")
    p_build.set_defaults(func=_cmd_build_manifest)

    p_vec = sub.add_parser("dump-test-vectors", help="Write deterministic crypto test vectors")
    p_vec.add_argument("--out", required=True, help="Output crypto_vectors.json path")
    p_vec.set_defaults(func=_cmd_dump_test_vectors)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
