import base64
import hashlib
import hmac
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import sub_admin  # noqa: E402


class TestLegacyUrlCanonicalization(unittest.TestCase):
    def test_brief_example(self):
        raw = "  https://Panel.Old.com:8443/sub/AbCd_123/?flag=xray#MyVPN "
        self.assertEqual(
            sub_admin.canonicalize_legacy_url(raw),
            "/sub/AbCd_123?flag=xray",
        )

    def test_panel_url_formats(self):
        cases = [
            # Marzban
            (
                "https://panel.marzban.example:8443/sub/eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9/",
                "/sub/eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            ),
            # Remnawave
            (
                "https://sub.remna.example/api/sub/AbCdEf_12345?format=clash#MyProfile",
                "/api/sub/AbCdEf_12345?format=clash",
            ),
            # Hiddify
            (
                "https://hid.example.net/secretPath/12345678-1234-1234-1234-1234567890ab/all.txt?name=Device1",
                "/secretPath/12345678-1234-1234-1234-1234567890ab/all.txt?name=Device1",
            ),
            # V2Board
            (
                "https://v2b.example.org/api/v1/client/subscribe?token=deadbeef0123456789abcdef",
                "/api/v1/client/subscribe?token=deadbeef0123456789abcdef",
            ),
            # 3x-ui
            (
                "https://xui.example.com:2096/sub/ClientName123#My%20VPN",
                "/sub/ClientName123",
            ),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(sub_admin.canonicalize_legacy_url(raw), expected)

    def test_empty_and_root_paths(self):
        self.assertEqual(sub_admin.canonicalize_legacy_url("https://panel.example.com"), "/")
        self.assertEqual(sub_admin.canonicalize_legacy_url("https://panel.example.com/"), "/")
        self.assertEqual(
            sub_admin.canonicalize_legacy_url("https://panel.example.com?token=abc"),
            "/?token=abc",
        )

    def test_preserves_case_and_percent_encoding(self):
        raw = "https://Example.COM/Sub/AbC%20123/?Key=Val%2B1#Frag"
        self.assertEqual(
            sub_admin.canonicalize_legacy_url(raw),
            "/Sub/AbC%20123?Key=Val%2B1",
        )

    def test_invalid_urls_raise(self):
        for bad in ["", "   ", "not-a-url", "/only/path", "https://"]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    sub_admin.canonicalize_legacy_url(bad)


class TestKeyDerivationAndInviteLink(unittest.TestCase):
    def test_derive_legacy_client_secret_matches_hkdf_spec(self):
        url = "  https://Panel.Old.com:8443/sub/AbCd_123/?flag=xray#MyVPN "
        secret = sub_admin.derive_legacy_client_secret(url)
        self.assertEqual(len(secret), 32)

        expected = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"tgvpn-apk-salt-v1",
            info=b"tgvpn-legacy-url-v1",
        ).derive(b"/sub/AbCd_123?flag=xray")
        self.assertEqual(secret, expected)

    def test_legacy_secret_invariant_across_domain_rotation(self):
        old_url = "https://panel.old.com:8443/sub/AbCd_123/?flag=xray#Old"
        new_url = "http://new-mirror.example.org/sub/AbCd_123?flag=xray#New"
        self.assertEqual(
            sub_admin.derive_legacy_client_secret(old_url),
            sub_admin.derive_legacy_client_secret(new_url),
        )

    def test_invite_link_encoding_and_roundtrip(self):
        secret = bytes(range(32))
        sub_url = "https://panel.example.com/sub/token1"
        mirrors = ["https://m1.example.com/m.json", "https://m2.example.com/m.json"]
        link = sub_admin.encode_invite_link(secret, sub_url, mirrors)
        self.assertTrue(link.startswith("tgvpn://v1/"))
        payload_b64 = link[len("tgvpn://v1/") :]
        self.assertNotIn("=", payload_b64)

        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        expected_k = base64.urlsafe_b64encode(secret).rstrip(b"=").decode("ascii")
        self.assertEqual(payload, {"k": expected_k, "u": sub_url, "m": mirrors})

    def test_slot_id_and_slot_key_derivation(self):
        secret = hashlib.sha256(b"test-secret").digest()
        salt = b"0123456789abcdef"

        slot_id = sub_admin.derive_slot_id(secret)
        expected_slot_id = hmac.new(
            secret, b"tgvpn-slot-id-v1", hashlib.sha256
        ).hexdigest()[:16]
        self.assertEqual(slot_id, expected_slot_id)
        self.assertEqual(len(slot_id), 16)
        self.assertEqual(slot_id, slot_id.lower())

        slot_key = sub_admin.derive_slot_key(secret, salt)
        expected_slot_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"tgvpn-slot-enc-v1",
        ).derive(secret)
        self.assertEqual(slot_key, expected_slot_key)


class TestSlotEncryptionAndManifestSigning(unittest.TestCase):
    def test_slot_encrypt_decrypt_and_aad_binding(self):
        secret = os.urandom(32)
        salt = os.urandom(16)
        version = 7
        slot_id = sub_admin.derive_slot_id(secret)
        slot_key = sub_admin.derive_slot_key(secret, salt)
        nonce = b"\x01" * 12

        slot_b64 = sub_admin.encrypt_slot(
            slot_key=slot_key,
            slot_id=slot_id,
            version=version,
            status="active",
            sub_urls=["https://panel.example.com/sub/xyz"],
            mirrors=["https://m1.example.com/manifest.json"],
            refresh_sec=21600,
            nonce=nonce,
        )

        raw = base64.b64decode(slot_b64)
        self.assertEqual(raw[:12], nonce)
        aad = f"v{version}|{slot_id}".encode("utf-8")
        pt = AESGCM(slot_key).decrypt(nonce, raw[12:], aad)
        obj = json.loads(pt.decode("utf-8"))
        self.assertEqual(
            obj,
            {
                "status": "active",
                "sub_urls": ["https://panel.example.com/sub/xyz"],
                "mirrors": ["https://m1.example.com/manifest.json"],
                "refresh_sec": 21600,
            },
        )

        # Wrong version AAD must fail
        with self.assertRaises(InvalidTag):
            AESGCM(slot_key).decrypt(nonce, raw[12:], f"v{version + 1}|{slot_id}".encode("utf-8"))

        # Wrong slot_id AAD must fail
        with self.assertRaises(InvalidTag):
            AESGCM(slot_key).decrypt(nonce, raw[12:], f"v{version}|0000000000000000".encode("utf-8"))

    def test_revoked_slot_forces_empty_sub_urls(self):
        secret = os.urandom(32)
        salt = os.urandom(16)
        slot_id = sub_admin.derive_slot_id(secret)
        slot_key = sub_admin.derive_slot_key(secret, salt)
        slot_b64 = sub_admin.encrypt_slot(
            slot_key=slot_key,
            slot_id=slot_id,
            version=1,
            status="revoked",
            sub_urls=["https://should-be-stripped.example/sub/1"],
            mirrors=["https://m1.example.com/manifest.json"],
            refresh_sec=21600,
            nonce=b"\x02" * 12,
        )
        decrypted = sub_admin.decrypt_slot(slot_b64, secret, salt, 1)
        self.assertEqual(decrypted["status"], "revoked")
        self.assertEqual(decrypted["sub_urls"], [])

    def test_manifest_canonical_signing_and_tamper_detection(self):
        priv_hex, pub_hex = sub_admin.generate_ed25519_keypair()
        self.assertEqual(len(priv_hex), 64)
        self.assertEqual(len(pub_hex), 64)

        salt = b"\xaa" * 16
        mirrors = ["https://z.example/m.json", "https://a.example/m.json"]
        slots = {
            "ffff000011112222": "c2xvdDI=",
            "0000111122223333": "c2xvdDE=",
        }
        manifest = sub_admin.sign_manifest(
            ed25519_private_hex=priv_hex,
            version=3,
            iat=1700000000,
            exp=1702592000,
            manifest_salt_16b=salt,
            mirrors=mirrors,
            slots=slots,
        )

        # Verify against manual canonical message construction
        canonical = (
            "tgvpn-manifest-v1\n"
            "3\n"
            "1700000000\n"
            "1702592000\n"
            f"{base64.b64encode(salt).decode('ascii')}\n"
            "https://a.example/m.json,https://z.example/m.json\n"
            "0000111122223333:c2xvdDE=\n"
            "ffff000011112222:c2xvdDI="
        ).encode("utf-8")
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        pub.verify(base64.b64decode(manifest["sig"]), canonical)
        self.assertTrue(sub_admin.verify_manifest_signature(manifest, pub_hex))

        # Tamper detection on every signed component
        for field, mutated in [
            ("v", 4),
            ("iat", 1700000001),
            ("exp", 1702592001),
            ("salt", base64.b64encode(b"\xbb" * 16).decode("ascii")),
            ("mirrors", ["https://evil.example/m.json"]),
            ("slots", {"0000111122223333": "dGFtcGVy", "ffff000011112222": "c2xvdDI="}),
        ]:
            with self.subTest(tampered_field=field):
                bad = dict(manifest)
                bad[field] = mutated
                self.assertFalse(sub_admin.verify_manifest_signature(bad, pub_hex))


class TestCliWorkflowAndZeroLeakage(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        self.state_path = self.tmp / "state.secret.json"
        self.manifest_path = self.tmp / "manifest.json"

    def tearDown(self):
        self.tmpdir.cleanup()

    def _run_cli(self, *args: str) -> subprocess.CompletedProcess:
        cmd = [sys.executable, str(THIS_DIR / "sub_admin.py"), *args]
        return subprocess.run(cmd, capture_output=True, text=True, check=True)

    def test_script_is_executable(self):
        script = THIS_DIR / "sub_admin.py"
        mode = script.stat().st_mode
        self.assertTrue(bool(mode & stat.S_IXUSR), "sub_admin.py must have +x permission")

    def test_full_cli_lifecycle_and_zero_plaintext_leakage(self):
        # 1. init
        res_init = self._run_cli(
            "init",
            "--state",
            str(self.state_path),
            "--mirror",
            "https://cdn1.mirror.example/m.json",
            "--mirror",
            "https://cdn2.mirror.example/m.json",
        )
        pubkey_hex = res_init.stdout.strip()
        self.assertEqual(len(pubkey_hex), 64)
        bytes.fromhex(pubkey_hex)
        self.assertEqual(stat.S_IMODE(self.state_path.stat().st_mode), 0o600)

        # 2. issue + import-url + extra client
        res_issue = self._run_cli(
            "issue",
            "--state",
            str(self.state_path),
            "--client",
            "alice_vip",
            "--sub-url",
            "https://secret-marzban.panel.invalid:8443/sub/SuperSecretTokenAlice",
            "--backup-url",
            "https://backup-panel.invalid/sub/BackupTokenAlice",
        )
        self.assertIn("tgvpn://v1/", res_issue.stdout)
        self.assertIn("#", res_issue.stdout)

        res_import = self._run_cli(
            "import-url",
            "--state",
            str(self.state_path),
            "--client",
            "bob_legacy",
            "--sub-url",
            "https://secret-xui.panel.invalid:2096/sub/LegacySecretBob?flag=xray#Bob",
        )
        self.assertIn("#", res_import.stdout)

        self._run_cli(
            "issue",
            "--state",
            str(self.state_path),
            "--client",
            "charlie_revoked",
            "--sub-url",
            "https://secret-marzban.panel.invalid:8443/sub/RevokedTokenCharlie",
        )

        # 3. rotate-domain (only matches secret-marzban.panel.invalid, preserves port :8443)
        self._run_cli(
            "rotate-domain",
            "--state",
            str(self.state_path),
            "--from-host",
            "secret-marzban.panel.invalid",
            "--to-host",
            "rotated-gateway.invalid",
        )

        # 4. set-url for bob_legacy
        self._run_cli(
            "set-url",
            "--state",
            str(self.state_path),
            "--client",
            "bob_legacy",
            "--sub-url",
            "https://updated-xui.invalid:2096/sub/LegacySecretBob?flag=xray",
        )

        # 5. revoke charlie_revoked
        self._run_cli(
            "revoke",
            "--state",
            str(self.state_path),
            "--client",
            "charlie_revoked",
        )

        # 6. build-manifest twice -> monotonic version 1 then 2
        self._run_cli(
            "build-manifest",
            "--state",
            str(self.state_path),
            "--out",
            str(self.manifest_path),
            "--ttl-days",
            "30",
        )
        m1_raw = self.manifest_path.read_text(encoding="utf-8")
        m1 = json.loads(m1_raw)
        self.assertEqual(m1["v"], 1)
        self.assertEqual(m1["exp"] - m1["iat"], 30 * 86400)
        self.assertTrue(sub_admin.verify_manifest_signature(m1, pubkey_hex))

        # Zero-plaintext leakage check on serialized manifest.json
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        forbidden_substrings = [
            "secret-marzban.panel.invalid",
            "rotated-gateway.invalid",
            "backup-panel.invalid",
            "secret-xui.panel.invalid",
            "updated-xui.invalid",
            "SuperSecretTokenAlice",
            "BackupTokenAlice",
            "LegacySecretBob",
            "RevokedTokenCharlie",
            "alice_vip",
            "bob_legacy",
            "charlie_revoked",
        ]
        for client_rec in state["clients"].values():
            raw_secret = bytes.fromhex(client_rec["client_secret_hex"])
            forbidden_substrings.append(client_rec["client_secret_hex"])
            forbidden_substrings.append(base64.b64encode(raw_secret).decode("ascii"))
            forbidden_substrings.append(
                base64.urlsafe_b64encode(raw_secret).rstrip(b"=").decode("ascii")
            )

        for needle in forbidden_substrings:
            with self.subTest(forbidden=needle):
                self.assertNotIn(needle, m1_raw)

        # Decrypt and verify state inside manifest
        salt1 = base64.b64decode(m1["salt"])
        alice_secret = bytes.fromhex(state["clients"]["alice_vip"]["client_secret_hex"])
        alice_slot = sub_admin.decrypt_slot(
            m1["slots"][sub_admin.derive_slot_id(alice_secret)],
            alice_secret,
            salt1,
            1,
        )
        self.assertEqual(alice_slot["status"], "active")
        self.assertEqual(
            alice_slot["sub_urls"],
            [
                "https://rotated-gateway.invalid:8443/sub/SuperSecretTokenAlice",
                "https://backup-panel.invalid/sub/BackupTokenAlice",
            ],
        )

        bob_secret = bytes.fromhex(state["clients"]["bob_legacy"]["client_secret_hex"])
        bob_slot = sub_admin.decrypt_slot(
            m1["slots"][sub_admin.derive_slot_id(bob_secret)],
            bob_secret,
            salt1,
            1,
        )
        self.assertEqual(
            bob_slot["sub_urls"],
            ["https://updated-xui.invalid:2096/sub/LegacySecretBob?flag=xray"],
        )

        charlie_secret = bytes.fromhex(state["clients"]["charlie_revoked"]["client_secret_hex"])
        charlie_slot = sub_admin.decrypt_slot(
            m1["slots"][sub_admin.derive_slot_id(charlie_secret)],
            charlie_secret,
            salt1,
            1,
        )
        self.assertEqual(charlie_slot["status"], "revoked")
        self.assertEqual(charlie_slot["sub_urls"], [])

        # Second build increments version monotonically
        self._run_cli(
            "build-manifest",
            "--state",
            str(self.state_path),
            "--out",
            str(self.manifest_path),
        )
        m2 = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(m2["v"], 2)
        self.assertTrue(sub_admin.verify_manifest_signature(m2, pubkey_hex))

    def test_dump_test_vectors_deterministic_and_valid(self):
        v1_path = self.tmp / "vectors1.json"
        v2_path = self.tmp / "vectors2.json"

        self._run_cli("dump-test-vectors", "--out", str(v1_path))
        self._run_cli("dump-test-vectors", "--out", str(v2_path))

        raw1 = v1_path.read_text(encoding="utf-8")
        raw2 = v2_path.read_text(encoding="utf-8")
        self.assertEqual(raw1, raw2, "Test vector generation must be deterministic")

        vectors = json.loads(raw1)
        for key in [
            "ed25519_pubkey_hex",
            "invite_client",
            "legacy_url_client",
            "revoked_client",
            "manifest_v15",
            "tampered_manifest",
        ]:
            self.assertIn(key, vectors)

        pubkey_hex = vectors["ed25519_pubkey_hex"]
        manifest = vectors["manifest_v15"]
        self.assertEqual(manifest["v"], 15)
        self.assertTrue(sub_admin.verify_manifest_signature(manifest, pubkey_hex))
        self.assertFalse(
            sub_admin.verify_manifest_signature(vectors["tampered_manifest"], pubkey_hex)
        )

        salt = base64.b64decode(manifest["salt"])
        for client_key in ["invite_client", "legacy_url_client", "revoked_client"]:
            entry = vectors[client_key]
            secret = bytes.fromhex(entry["client_secret_hex"])
            slot_id = sub_admin.derive_slot_id(secret)
            self.assertEqual(slot_id, entry["slot_id"])
            self.assertEqual(sub_admin.derive_slot_key(secret, salt).hex(), entry["slot_key_hex"])
            decrypted = sub_admin.decrypt_slot(
                manifest["slots"][slot_id], secret, salt, manifest["v"]
            )
            self.assertEqual(decrypted, entry["expected_plaintext"])

    def test_import_url_warns_on_short_token(self):
        self._run_cli("init", "--state", str(self.state_path))
        res = self._run_cli(
            "import-url",
            "--state",
            str(self.state_path),
            "--client",
            "short_tok",
            "--sub-url",
            "https://panel.example.com/sub/abc",
        )
        self.assertIn("WARNING:", res.stderr)
        self.assertIn("tgvpn://v1/", res.stderr)


if __name__ == "__main__":
    unittest.main()
