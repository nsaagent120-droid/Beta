"""Tests de non-régression du dépôt SALOMON REV.

Ces tests vérifient la structure publiée, la licence, la compilation,
la syntaxe Bash, les règles YARA, z3 et le pipeline de rapport HTML.
"""
from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLKIT = ROOT / "SalomonREV-Toolkit"
RULES = TOOLKIT / "rules" / "salomonrev-rules.yar"
SAMPLE = ROOT / "test-samples" / "suspicious_demo.elf"
SAMPLE_C = ROOT / "test-samples" / "suspicious_demo.c"
LOGO = ROOT / "docs" / "assets" / "salomonrev-logo.png"
REBUILD = ROOT / "scripts" / "experimental" / "rebuild-salomonrev.sh"

EXPECTED_YARA = {
    "salomon_upx_packed",
    "salomon_ransomware_note",
    "salomon_anti_debug",
    "salomon_net_exfil",
    "salomon_suspicious_c2_url",
    "salomon_powershell_enc",
    "salomon_eicar_test",
}


def run(cmd, *, env=None, timeout=60):
    full_env = os.environ.copy()
    bin_dir = str(Path(sys.executable).parent)
    full_env["PATH"] = bin_dir + os.pathsep + full_env.get("PATH", "")
    if env:
        full_env.update(env)
    return subprocess.run(
        [str(part) for part in cmd],
        cwd=str(ROOT),
        env=full_env,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def test_license_notice_and_non_affiliation():
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    third_party = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "Apache License" in license_text
    assert "Version 2.0" in license_text
    assert "MIT License" not in license_text
    assert "National Security Agency" in notice
    assert "not affiliated" in notice.lower()
    assert "Apache License" in notice
    assert "National Security Agency" in third_party
    assert "affilié ni à" in readme.lower()
    assert "Apache" in readme


def test_repository_layout_and_branding():
    for path in (ROOT / "LICENSE", ROOT / "NOTICE", RULES, SAMPLE, SAMPLE_C,
                 LOGO, REBUILD, ROOT / "scripts" / "experimental" / "README.md",
                 ROOT / "docs" / "BINARY-DOWNLOAD.md",
                 ROOT / ".github" / "workflows" / "quality.yml",
                 ROOT / ".github" / "workflows" / "release.yml"):
        assert path.is_file(), f"fichier manquant : {path.relative_to(ROOT)}"

    assert not (ROOT / "rebuild-salomonrev.sh").exists()
    assert not (TOOLKIT / "salomonrev-logo.png").exists()

    data = LOGO.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    width, height = struct.unpack(">II", data[16:24])
    assert (width, height) == (256, 256)
    assert len(data) < 64 * 1024


def test_no_hardcoded_developer_home_path():
    needle = "/home/" + "user/Beta"
    ignored_dirs = {".git", "__pycache__", ".pytest_cache", ".venv", "venv"}
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if any(part in ignored_dirs for part in rel.parts):
            continue
        if path.suffix in {".elf", ".png"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        assert needle not in text, f"chemin codé en dur dans {rel}"


def test_spdx_headers_on_sources():
    sources = (
        list(TOOLKIT.glob("*.py"))
        + list((TOOLKIT / "ghidra_scripts").glob("*.py"))
        + list(TOOLKIT.glob("*.sh"))
        + [RULES, SAMPLE_C, REBUILD]
    )
    assert sources
    for source in sources:
        text = source.read_text(encoding="utf-8", errors="ignore")
        assert "SPDX-License-Identifier: Apache-2.0" in text, source.relative_to(ROOT)


def test_python_sources_compile():
    result = run([sys.executable, "-m", "compileall", "-q",
                  "SalomonREV-Toolkit", "tests"], timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr


def test_shell_scripts_syntax():
    scripts = sorted(
        list(TOOLKIT.glob("*.sh"))
        + list((ROOT / "scripts").rglob("*.sh"))
    )
    assert scripts
    for script in scripts:
        result = run(["bash", "-n", script])
        assert result.returncode == 0, f"{script.relative_to(ROOT)} : {result.stderr}"


def test_yara_rules_compile_and_match_sample():
    yara = __import__("yara")
    rules = yara.compile(filepath=str(RULES))
    rule_names = {
        line.split()[1]
        for line in RULES.read_text(encoding="utf-8").splitlines()
        if line.startswith("rule ")
    }
    assert len(rule_names) == 12
    matches = {m.rule for m in rules.match(str(SAMPLE))}
    assert EXPECTED_YARA <= matches, f"détections manquantes : {EXPECTED_YARA - matches}"


def test_yara_scanner_cli_json(tmp_path):
    out = tmp_path / "scan.json"
    result = run([sys.executable, TOOLKIT / "salomon_yara.py",
                  "-q", "--json", out, SAMPLE])
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert isinstance(payload, list) and len(payload) == 1
    entry = payload[0]
    assert entry["file"].endswith("suspicious_demo.elf")
    assert EXPECTED_YARA <= {m["rule"] for m in entry["matches"]}
    assert any("evil.example-demo.test" in url
               for url in entry["iocs"].get("url", []))


def test_z3_demo():
    result = run([sys.executable, TOOLKIT / "salomon_z3.py", "--demo"])
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ÉCHEC" not in result.stdout
    assert "OK" in result.stdout
    assert "True" in result.stdout


def test_ai_heuristic_fallback(tmp_path):
    out = tmp_path / "ai.json"
    env = {
        "SALOMON_AI_URL": "http://127.0.0.1:1/v1/chat/completions",
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
    }
    result = run([sys.executable, TOOLKIT / "salomon_ai.py",
                  "--rename", "--json", out, SAMPLE_C], env=env, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["mode"].startswith("heuristique")
    assert payload["functions"]
    assert any(f.get("proposed") and f["proposed"] != f["original"]
               for f in payload["functions"])


def test_batch_pipeline_generates_html(tmp_path):
    out = tmp_path / "out"
    result = run(["bash", TOOLKIT / "salomon_batch.sh",
                  ROOT / "test-samples", out], timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr

    scan = out / "suspicious_demo.elf.yara.json"
    assert scan.is_file()
    payload = json.loads(scan.read_text(encoding="utf-8"))
    assert EXPECTED_YARA <= {m["rule"] for m in payload[0]["matches"]}

    report = out / "SALOMONREV-rapport-consolide.html"
    assert report.is_file()
    html = report.read_text(encoding="utf-8")
    assert "suspicious_demo.elf" in html
    assert "salomon_upx_packed" in html


def test_batch_pipeline_handles_empty_sample_dir(tmp_path):
    samples = tmp_path / "empty"
    samples.mkdir()
    out = tmp_path / "out-empty"
    result = run(["bash", TOOLKIT / "salomon_batch.sh", samples, out])
    assert result.returncode == 0, result.stdout + result.stderr
    assert not (out / "SALOMONREV-rapport-consolide.html").exists()
    assert "Aucun résultat JSON à consolider" in result.stderr
