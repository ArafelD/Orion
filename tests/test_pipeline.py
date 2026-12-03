import hashlib
import json

from conftest import run_cli


def _ids(lab_root):
    out = set()
    for p in sorted((lab_root / "output" / "events").glob("*.jsonl")):
        out |= {json.loads(line)["event"]["id"] for line in p.read_text().splitlines()}
    return out


def test_full_offline_pipeline_and_report(lab_root):
    run_cli(lab_root, "all", "--offline")
    report = (lab_root / "output" / "report.md").read_text()
    for fid in ("F1", "F2", "F3", "F4", "F5"):
        assert f"### {fid} —" in report
    assert "**Confiança:** alta" in report.split("### F2")[0]            # F1
    assert "Confiança:** baixa" in report.split("### F5")[1]             # F5 não é evidência
    assert "NightHeron" in report.split("## 7.")[1].split("## 8.")[0]    # quarentena
    assert "Houve exfiltração volumosa" in report                         # hipótese sem sustentação


def test_pipeline_is_reproducible(lab_root):
    run_cli(lab_root, "all", "--offline")
    first = _ids(lab_root)
    report1 = hashlib.sha256((lab_root / "output" / "report.md").read_bytes()).hexdigest()
    run_cli(lab_root, "all", "--offline")
    assert first == _ids(lab_root)
    assert report1 == hashlib.sha256((lab_root / "output" / "report.md").read_bytes()).hexdigest()


def test_indicators_expire_with_as_of(lab_root):
    run_cli(lab_root, "all", "--offline")
    run_cli(lab_root, "correlate", "--as-of", "2026-08-01T00:00:00Z")
    section = (lab_root / "output" / "report.md").read_text().split("## 5.")[1].split("## 6.")[0]
    assert "expirado" in section and "| ativo |" not in section


def test_events_follow_common_schema(lab_root):
    run_cli(lab_root, "all", "--offline")
    for p in (lab_root / "output" / "events").glob("*.jsonl"):
        for line in p.read_text().splitlines():
            ev = json.loads(line)
            assert ev["lab"]["synthetic"] is True
            assert ev["lab"]["evidence_type"] in {"observation", "inference", "hypothesis"}
            assert ev["@timestamp"].endswith("Z") and ev["event"]["id"]
