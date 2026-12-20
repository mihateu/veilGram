#!/usr/bin/env python3
"""Unit tests for tools/gen_native_credentials.py."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_native_credentials as gnc


class TestGenNativeCredentials(unittest.TestCase):
    def test_missing_credentials_disables_native_creds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "out.h"
            gnc.generate_header(root, output_path=out, env={})
            content = out.read_text(encoding="utf-8")
            self.assertIn("#define TGVPN_HAS_NATIVE_APP_CREDS 0", content)

    def test_partial_credentials_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ValueError):
                gnc.resolve_credentials(root, env={"TELEGRAM_APP_ID": "123456"})
            with self.assertRaises(ValueError):
                gnc.resolve_credentials(root, env={"TELEGRAM_APP_HASH": "0123456789abcdef0123456789abcdef"})

    def test_invalid_credentials_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for bad_id in ("0", "-5", "abc", "2147483648"):
                with self.assertRaises(ValueError):
                    gnc.resolve_credentials(
                        root,
                        env={"TELEGRAM_APP_ID": bad_id, "TELEGRAM_APP_HASH": "abcdef1234567890abcdef1234567890"},
                    )
            with self.assertRaises(ValueError):
                gnc.resolve_credentials(
                    root,
                    env={"TELEGRAM_APP_ID": "123456", "TELEGRAM_APP_HASH": "bad hash with space"},
                )

    def test_secrets_file_fallback_and_env_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "local.secrets.env").write_text(
                '# comment\nTELEGRAM_APP_ID=998877\nTELEGRAM_APP_HASH="fedcba9876543210fedcba9876543210"\n',
                encoding="utf-8",
            )
            creds = gnc.resolve_credentials(root, env={})
            self.assertEqual(creds, (998877, "fedcba9876543210fedcba9876543210"))

            override = gnc.resolve_credentials(
                root,
                env={
                    "TELEGRAM_APP_ID": "112233",
                    "TELEGRAM_APP_HASH": "00112233445566778899aabbccddeeff",
                },
            )
            self.assertEqual(override, (112233, "00112233445566778899aabbccddeeff"))

    def test_no_plaintext_and_fresh_randomness(self) -> None:
        app_id = "42198765"
        app_hash = "9f8e7d6c5b4a39281726354453627180"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            h1 = root / "h1.h"
            h2 = root / "h2.h"
            env = {"TELEGRAM_APP_ID": app_id, "TELEGRAM_APP_HASH": app_hash}
            gnc.generate_header(root, output_path=h1, env=env)
            gnc.generate_header(root, output_path=h2, env=env)

            c1 = h1.read_text(encoding="utf-8")
            c2 = h2.read_text(encoding="utf-8")
            self.assertNotEqual(c1, c2)

            for content in (c1, c2):
                self.assertIn("#define TGVPN_HAS_NATIVE_APP_CREDS 1", content)
                self.assertNotIn(app_id, content)
                self.assertNotIn(f"{int(app_id):08x}", content.lower())
                self.assertNotIn(app_hash, content.lower())

    def test_cpp_roundtrip_decode_and_no_rodata_leak(self) -> None:
        cxx = shutil.which("clang++") or shutil.which("g++")
        if cxx is None:
            self.skipTest("No C++ compiler found on PATH")

        app_id = "42198765"
        app_hash = "9f8e7d6c5b4a39281726354453627180"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            header = root / "VpnApiCredentialsGenerated.h"
            gnc.generate_header(
                root,
                output_path=header,
                env={"TELEGRAM_APP_ID": app_id, "TELEGRAM_APP_HASH": app_hash},
            )
            driver = root / "main.cpp"
            driver.write_text(
                '#include <cstdio>\n'
                '#include "VpnApiCredentialsGenerated.h"\n'
                "int main() {\n"
                "    char buf[65];\n"
                "    if (!decodeAppHash(buf)) return 2;\n"
                '    std::printf("%u|%s\\n", decodeAppId(), buf);\n'
                "    return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            exe = root / "test_bin"
            subprocess.run(
                [cxx, "-std=c++20", "-O2", "-I", str(root), str(driver), "-o", str(exe)],
                check=True,
            )
            out = subprocess.check_output([str(exe)], text=True).strip()
            self.assertEqual(out, f"{app_id}|{app_hash}")

            binary_bytes = exe.read_bytes()
            self.assertNotIn(app_id.encode("ascii"), binary_bytes)
            self.assertNotIn(app_hash.encode("ascii"), binary_bytes)


if __name__ == "__main__":
    unittest.main()
