#!/usr/bin/env python3
"""Automated project integrity, test-suite, upstream-isolation, and security verifier."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_UPSTREAM_BASE = "4a0740dc2a41e53bbb563eee9dafdcf3999bb8d7"

ISOLATED_PREFIXES = (
    "TMessagesProj_Modules/vpnbypass/",
    "TMessagesProj_AppHuawei/src/main/res/",
    "TMessagesProj/jni/voip/VpnSocks5",
    "TMessagesProj/jni/voip/tests/",
    "tools/",
    "scripts/",
    "docs/",
    ".github/",
)

ISOLATED_EXACT_FILES = {
    "Dockerfile.build",
    ".dockerignore",
    "README_RU.md",
}

APPROVED_UPSTREAM_HOOKS = {
    "README.md",
    "gradle.properties",
    ".gitignore",
    "settings.gradle",
    "TMessagesProj/build.gradle",
    "TMessagesProj/jni/CMakeLists.txt",
    "TMessagesProj/jni/voip/CMakeLists.txt",
    "TMessagesProj/jni/voip/org_telegram_messenger_voip_Instance.cpp",
    "TMessagesProj/src/main/java/org/telegram/messenger/ApplicationLoader.java",
    "TMessagesProj/src/main/java/org/telegram/messenger/BuildVars.java",
    "TMessagesProj/src/main/java/org/telegram/messenger/PushListenerController.java",
    "TMessagesProj/src/main/java/org/telegram/messenger/ScreenReceiver.java",
    "TMessagesProj/src/main/java/org/telegram/messenger/voip/Instance.java",
    "TMessagesProj/src/main/java/org/telegram/messenger/voip/NativeInstance.java",
    "TMessagesProj/src/main/java/org/telegram/messenger/voip/VoIPService.java",
    "TMessagesProj/src/main/java/org/telegram/tgnet/ConnectionsManager.java",
    "TMessagesProj/src/main/java/org/telegram/ui/IntroActivity.java",
    "TMessagesProj/src/main/java/org/telegram/ui/LoginActivity.java",
    "TMessagesProj/src/main/java/org/telegram/ui/ProxyListActivity.java",
    "TMessagesProj/src/main/java/org/telegram/ui/web/BotWebViewContainer.java",
    "TMessagesProj_AppHuawei/agconnect-services.json",
    "TMessagesProj_AppHuawei/build.gradle",
    "TMessagesProj_AppHuawei/google-services.json",
    "TMessagesProj_AppHuawei/src/main/java/org/telegram/messenger/HuaweiApplicationLoader.java",
}

FORBIDDEN_SUBMODULE_PREFIXES = (
    "TMessagesProj/jni/tgcalls",
    "TMessagesProj/jni/voip/webrtc",
    "TMessagesProj/jni/td",
    "TMessagesProj/jni/third_party/",
)

REQUIRED_ARTIFACTS = (
    "Dockerfile.build",
    ".dockerignore",
    ".github/workflows/build-apk.yml",
    "scripts/build-libxray.sh",
    "scripts/build-local.sh",
    "scripts/update-upstream.sh",
    "docs/OPERATOR_GUIDE.md",
)

REQUIRED_SCRIPTS = (
    "scripts/build-libxray.sh",
    "scripts/build-local.sh",
    "scripts/update-upstream.sh",
)

UPSTREAM_ALLOWED_KEYSTORES = {
    "TMessagesProj/config/release.keystore",
}


def run_cmd(
    cmd: list[str],
    cwd: Path,
    capture: bool = True,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        text=True,
        capture_output=capture,
        check=False,
    )


def detect_base_commit(repo_root: Path, explicit_base: str | None) -> str:
    if explicit_base:
        res = run_cmd(["git", "rev-parse", "--verify", f"{explicit_base}^{{commit}}"], repo_root)
        if res.returncode != 0:
            raise RuntimeError(f"Invalid --base-commit {explicit_base!r}: {res.stderr.strip()}")
        return res.stdout.strip()

    upstream_ref = run_cmd(["git", "rev-parse", "--verify", "upstream/master"], repo_root)
    if upstream_ref.returncode == 0:
        mb = run_cmd(["git", "merge-base", "HEAD", "upstream/master"], repo_root)
        if mb.returncode == 0 and mb.stdout.strip():
            return mb.stdout.strip()

    anc = run_cmd(["git", "merge-base", "--is-ancestor", DEFAULT_UPSTREAM_BASE, "HEAD"], repo_root)
    if anc.returncode == 0:
        return DEFAULT_UPSTREAM_BASE

    root = run_cmd(["git", "rev-list", "--max-parents=0", "HEAD"], repo_root)
    if root.returncode == 0 and root.stdout.strip():
        return root.stdout.strip().splitlines()[-1]

    raise RuntimeError("Unable to determine upstream base commit")


def check_java_core_tests(repo_root: Path) -> list[str]:
    gradle_bin = shutil.which("gradle")
    if gradle_bin:
        cmd = [gradle_bin, "--no-daemon", "-p", "TMessagesProj_Modules/vpnbypass/core", "test"]
    else:
        gradlew = repo_root / "gradlew"
        if not gradlew.exists():
            return ["Neither 'gradle' on PATH nor './gradlew' exists"]
        cmd = [str(gradlew), "--no-daemon", "-p", "TMessagesProj_Modules/vpnbypass/core", "test"]

    res = run_cmd(cmd, repo_root, capture=True)
    if res.returncode != 0:
        return [
            f"Gradle :vpnbypass:core test failed (exit {res.returncode}):\n"
            f"{res.stdout}\n{res.stderr}".strip()
        ]
    return []


def check_python_subadmin_tests(repo_root: Path) -> list[str]:
    venv_python = repo_root / "tools" / "sub-admin" / ".venv" / "bin" / "python"
    py_exe = str(venv_python) if venv_python.exists() else sys.executable
    errors: list[str] = []
    for start_dir, label in (
        ("tools/sub-admin", "Python sub-admin tests"),
        ("tools", "Python tools tests"),
    ):
        cmd = [py_exe, "-B", "-m", "unittest", "discover", "-s", start_dir, "-p", "test_*.py"]
        res = run_cmd(cmd, repo_root, capture=True)
        if res.returncode != 0:
            errors.append(
                f"{label} failed (exit {res.returncode}):\n"
                f"{res.stdout}\n{res.stderr}".strip()
            )
    return errors


def check_cpp_asan_tests(repo_root: Path) -> list[str]:
    src_dir = repo_root / "TMessagesProj" / "jni" / "voip" / "tests"
    if not (src_dir / "CMakeLists.txt").exists():
        return [f"Missing C++ test CMakeLists.txt at {src_dir}"]

    with tempfile.TemporaryDirectory(prefix="vpnbypass-cpp-test-") as tmp_dir:
        cfg = run_cmd(["cmake", "-S", str(src_dir), "-B", tmp_dir], repo_root, capture=True)
        if cfg.returncode != 0:
            return [f"CMake configure failed:\n{cfg.stdout}\n{cfg.stderr}".strip()]

        bld = run_cmd(["cmake", "--build", tmp_dir], repo_root, capture=True)
        if bld.returncode != 0:
            return [f"CMake build failed:\n{bld.stdout}\n{bld.stderr}".strip()]

        tst = run_cmd(["ctest", "--test-dir", tmp_dir, "--output-on-failure"], repo_root, capture=True)
        if tst.returncode != 0:
            return [f"CTest ASan/UBSan failed:\n{tst.stdout}\n{tst.stderr}".strip()]

    return []


def get_changed_paths(repo_root: Path, base_commit: str) -> tuple[list[str], list[str]]:
    diff_res = run_cmd(["git", "diff", "--name-only", f"{base_commit}..HEAD"], repo_root)
    if diff_res.returncode != 0:
        raise RuntimeError(f"git diff failed: {diff_res.stderr.strip()}")
    committed = [line.strip() for line in diff_res.stdout.splitlines() if line.strip()]

    wt_res = run_cmd(["git", "status", "--porcelain", "--untracked-files=all"], repo_root)
    if wt_res.returncode != 0:
        raise RuntimeError(f"git status failed: {wt_res.stderr.strip()}")
    working_tree: list[str] = []
    for line in wt_res.stdout.splitlines():
        if not line:
            continue
        entry = line[3:]
        if " -> " in entry:
            entry = entry.split(" -> ", 1)[1]
        entry = entry.strip().strip('"')
        if entry:
            working_tree.append(entry)

    all_paths = sorted(set(committed) | set(working_tree))
    return committed, all_paths


def check_submodules(repo_root: Path, changed_paths: list[str]) -> list[str]:
    errors: list[str] = []
    sub_res = run_cmd(["git", "submodule", "status"], repo_root)
    if sub_res.returncode != 0:
        return [f"git submodule status failed: {sub_res.stderr.strip()}"]

    for line in sub_res.stdout.splitlines():
        if not line.strip():
            continue
        status_char = line[0]
        if status_char in ("+", "U"):
            errors.append(f"Dirty or conflicted git submodule: {line.strip()}")

    for path in changed_paths:
        for prefix in FORBIDDEN_SUBMODULE_PREFIXES:
            if path == prefix.rstrip("/") or path.startswith(prefix):
                errors.append(f"Forbidden modification inside submodule path: {path}")

    return errors


def is_isolated_path(path: str) -> bool:
    if path in ISOLATED_EXACT_FILES:
        return True
    return any(path.startswith(prefix) for prefix in ISOLATED_PREFIXES)


def check_upstream_isolation(changed_paths: list[str]) -> list[str]:
    errors: list[str] = []
    for path in changed_paths:
        if is_isolated_path(path):
            continue
        if path in APPROVED_UPSTREAM_HOOKS:
            continue
        errors.append(f"Unapproved modification outside isolated dirs and hook allowlist: {path}")
    return errors


def check_security_invariants(repo_root: Path, changed_paths: list[str]) -> list[str]:
    errors: list[str] = []

    # 1. Zero android.net.VpnService usage in vpnbypass or modified Telegram files
    scan_paths: set[Path] = set()
    vpnbypass_dir = repo_root / "TMessagesProj_Modules" / "vpnbypass"
    if vpnbypass_dir.exists():
        for f in vpnbypass_dir.rglob("*"):
            if f.is_file() and f.suffix in (".java", ".kt", ".xml"):
                scan_paths.add(f)

    for rel in changed_paths:
        if rel.startswith("tools/") or rel.startswith("docs/"):
            continue
        p = repo_root / rel
        if p.is_file() and p.suffix in (".java", ".kt", ".cpp", ".h", ".xml"):
            scan_paths.add(p)

    for f in sorted(scan_paths):
        text = f.read_text(encoding="utf-8", errors="replace")
        if "android.net.VpnService" in text:
            errors.append(f"Forbidden android.net.VpnService reference in {f.relative_to(repo_root)}")

    # 2. Instance.java Proxy.toString() must not concatenate password
    instance_java = repo_root / "TMessagesProj" / "src" / "main" / "java" / "org" / "telegram" / "messenger" / "voip" / "Instance.java"
    if not instance_java.exists():
        errors.append("Missing Instance.java")
    else:
        inst_text = instance_java.read_text(encoding="utf-8")
        proxy_match = re.search(
            r"public static final class Proxy\b.*?^\s{4}\}",
            inst_text,
            flags=re.DOTALL | re.MULTILINE,
        )
        if not proxy_match:
            errors.append("Could not locate Instance.Proxy class in Instance.java")
        else:
            proxy_block = proxy_match.group(0)
            if re.search(r"\+\s*password\s*\+", proxy_block):
                errors.append("Instance.Proxy.toString() leaks raw password via '+ password +'")
            if "password='***'" not in proxy_block:
                errors.append("Instance.Proxy.toString() does not mask password as '***'")

    # 3. XrayConfigSynthesizer.java security invariants
    synth_java = (
        repo_root
        / "TMessagesProj_Modules"
        / "vpnbypass"
        / "core"
        / "src"
        / "main"
        / "java"
        / "org"
        / "telegram"
        / "vpnbypass"
        / "core"
        / "xray"
        / "XrayConfigSynthesizer.java"
    )
    creds_java = (
        repo_root
        / "TMessagesProj_Modules"
        / "vpnbypass"
        / "core"
        / "src"
        / "main"
        / "java"
        / "org"
        / "telegram"
        / "vpnbypass"
        / "core"
        / "security"
        / "SessionCredentials.java"
    )
    if not synth_java.exists():
        errors.append("Missing XrayConfigSynthesizer.java")
    else:
        synth_text = synth_java.read_text(encoding="utf-8")
        if '"0.0.0.0"' in synth_text:
            errors.append('XrayConfigSynthesizer.java must never bind to "0.0.0.0"')
        binds_loopback = '"127.0.0.1"' in synth_text
        if not binds_loopback and 'creds.getHost()' in synth_text and creds_java.exists():
            creds_text = creds_java.read_text(encoding="utf-8")
            binds_loopback = 'LOOPBACK_HOST = "127.0.0.1"' in creds_text
        if not binds_loopback:
            errors.append('XrayConfigSynthesizer.java must bind explicitly to "127.0.0.1"')
        if '"loglevel"' not in synth_text or '"none"' not in synth_text:
            errors.append('XrayConfigSynthesizer.java must set "loglevel" to "none"')
        if '"blackhole"' not in synth_text:
            errors.append('XrayConfigSynthesizer.java must include "blackhole" private CIDR routing')

    # 4. DoHResolver.java must enforce OutboundNodeValidator.isForbiddenTargetHost
    doh_java = (
        repo_root
        / "TMessagesProj_Modules"
        / "vpnbypass"
        / "core"
        / "src"
        / "main"
        / "java"
        / "org"
        / "telegram"
        / "vpnbypass"
        / "core"
        / "net"
        / "DoHResolver.java"
    )
    if not doh_java.exists():
        errors.append("Missing DoHResolver.java")
    else:
        doh_text = doh_java.read_text(encoding="utf-8")
        if "OutboundNodeValidator.isForbiddenTargetHost" not in doh_text:
            errors.append("DoHResolver.java must validate resolved IPs with OutboundNodeValidator.isForbiddenTargetHost")

    # 5. No private keys / keystores / generated secrets / manifests tracked or added
    sensitive_suffixes = (
        ".secret.json",
        ".secrets.env",
        ".keystore",
        ".jks",
        ".pem",
        ".p12",
        ".key",
        ".manifest.json",
    )
    sensitive_basenames = {
        "manifest.json",
        "VpnApiCredentialsGenerated.h",
    }

    def is_sensitive_path(path: str) -> bool:
        return path.endswith(sensitive_suffixes) or Path(path).name in sensitive_basenames

    ls_res = run_cmd(["git", "ls-files"], repo_root)
    if ls_res.returncode != 0:
        errors.append(f"git ls-files failed: {ls_res.stderr.strip()}")
    else:
        for tracked in ls_res.stdout.splitlines():
            tracked = tracked.strip()
            if not tracked:
                continue
            if is_sensitive_path(tracked) and tracked not in UPSTREAM_ALLOWED_KEYSTORES:
                errors.append(f"Sensitive key/keystore/secret file tracked in git: {tracked}")

    for changed in changed_paths:
        if is_sensitive_path(changed):
            errors.append(f"Sensitive key/keystore/secret file modified or added in branch: {changed}")

    # 6. Required build/CI/docs artifacts and executable + bash -n checks
    for rel in REQUIRED_ARTIFACTS:
        p = repo_root / rel
        if not p.is_file():
            errors.append(f"Missing required build/CI/doc artifact: {rel}")

    for rel in REQUIRED_SCRIPTS:
        p = repo_root / rel
        if p.is_file():
            if not os.access(p, os.X_OK):
                errors.append(f"Script is not executable (chmod +x required): {rel}")
            syn = run_cmd(["bash", "-n", str(p)], repo_root, capture=True)
            if syn.returncode != 0:
                errors.append(f"bash -n syntax check failed for {rel}: {syn.stderr.strip()}")

    # 7. APP_PACKAGE alignment across gradle.properties, google-services.json, and agconnect-services.json
    gradle_props = repo_root / "gradle.properties"
    app_package = None
    if gradle_props.exists():
        for line in gradle_props.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^\s*APP_PACKAGE\s*=\s*(\S+)\s*$", line)
            if m:
                app_package = m.group(1)
                break
    if not app_package:
        errors.append("Could not find APP_PACKAGE in gradle.properties")
    else:
        gs_path = repo_root / "TMessagesProj_AppHuawei" / "google-services.json"
        if not gs_path.is_file():
            errors.append("Missing TMessagesProj_AppHuawei/google-services.json")
        else:
            try:
                gs_data = json.loads(gs_path.read_text(encoding="utf-8"))
                gs_pkgs = {
                    c.get("client_info", {}).get("android_client_info", {}).get("package_name")
                    for c in gs_data.get("client", [])
                    if isinstance(c, dict)
                }
                if app_package not in gs_pkgs:
                    errors.append(
                        f"TMessagesProj_AppHuawei/google-services.json missing client entry for APP_PACKAGE={app_package}"
                    )
            except (json.JSONDecodeError, TypeError) as exc:
                errors.append(f"Invalid JSON in TMessagesProj_AppHuawei/google-services.json: {exc}")

        agc_path = repo_root / "TMessagesProj_AppHuawei" / "agconnect-services.json"
        if not agc_path.is_file():
            errors.append("Missing TMessagesProj_AppHuawei/agconnect-services.json")
        else:
            try:
                agc_data = json.loads(agc_path.read_text(encoding="utf-8"))
                agc_client_pkg = agc_data.get("client", {}).get("package_name")
                agc_app_info_pkg = agc_data.get("app_info", {}).get("package_name")
                agc_app_infos = {
                    entry.get("package_name")
                    for entry in agc_data.get("appInfos", [])
                    if isinstance(entry, dict)
                }
                if agc_client_pkg != app_package or agc_app_info_pkg != app_package or app_package not in agc_app_infos:
                    errors.append(
                        f"TMessagesProj_AppHuawei/agconnect-services.json not aligned with APP_PACKAGE={app_package}"
                    )
            except (json.JSONDecodeError, TypeError) as exc:
                errors.append(f"Invalid JSON in TMessagesProj_AppHuawei/agconnect-services.json: {exc}")

    # 8. Android API 23 compatibility scan across vpnbypass main sources
    forbidden_api_gt_23 = (
        "String.join(",
        "java.util.Base64",
        "List.of(",
        "Map.of(",
        "Set.of(",
        "java.nio.file.",
    )
    main_roots = (
        repo_root / "TMessagesProj_Modules" / "vpnbypass" / "core" / "src" / "main",
        repo_root / "TMessagesProj_Modules" / "vpnbypass" / "src" / "main",
    )
    for root_dir in main_roots:
        if not root_dir.exists():
            continue
        for java_file in sorted(root_dir.rglob("*.java")):
            text = java_file.read_text(encoding="utf-8", errors="replace")
            for token in forbidden_api_gt_23:
                if token in text:
                    errors.append(
                        f"Android API > 23 stdlib call '{token}' in {java_file.relative_to(repo_root)}"
                    )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Telegram VPN-bypass build, tests, isolation, and security.")
    parser.add_argument("--base-commit", default=None, help="Upstream base commit SHA to diff against")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    base_commit = detect_base_commit(repo_root, args.base_commit)
    print(f"[verify] Repository root: {repo_root}")
    print(f"[verify] Upstream base commit: {base_commit}")

    committed_paths, all_changed_paths = get_changed_paths(repo_root, base_commit)

    checks = [
        ("1. Java :vpnbypass:core unit tests", lambda: check_java_core_tests(repo_root)),
        ("2. Python tools/sub-admin unit tests", lambda: check_python_subadmin_tests(repo_root)),
        ("3. C++ ASan/UBSan vpn_socks5_test", lambda: check_cpp_asan_tests(repo_root)),
        ("4. Git submodule integrity", lambda: check_submodules(repo_root, all_changed_paths)),
        ("5. Upstream diff isolation", lambda: check_upstream_isolation(all_changed_paths)),
        ("6. Security invariants & build/doc artifacts", lambda: check_security_invariants(repo_root, all_changed_paths)),
    ]

    all_failures: list[str] = []
    for title, fn in checks:
        errs = fn()
        if errs:
            print(f"[FAIL] {title}")
            for err in errs:
                print(f"  - {err}")
            all_failures.extend(errs)
        else:
            print(f"[PASS] {title}")

    if all_failures:
        print(f"\nVerification FAILED ({len(all_failures)} issue(s)).", file=sys.stderr)
        return 1

    print(
        f"\nVerification PASSED (0 issues; {len(committed_paths)} committed / "
        f"{len(all_changed_paths)} total changed paths verified)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
