import json

import pytest
from conftest import HAS_TSHARK

from labtk import pcapanalyze, pcapgen


@pytest.fixture()
def pcap(tmp_path, monkeypatch):
    monkeypatch.setattr(pcapgen, "RAW_DIR", tmp_path)
    manifest = pcapgen.generate()
    return tmp_path / "scenario.pcap", manifest


def test_generation_is_deterministic(tmp_path, monkeypatch):
    monkeypatch.setattr(pcapgen, "RAW_DIR", tmp_path)
    a = pcapgen.generate()
    first = (tmp_path / "scenario.pcap").read_bytes()
    b = pcapgen.generate()
    assert a == b and first == (tmp_path / "scenario.pcap").read_bytes()


def test_detectors_find_embedded_behaviors(pcap):
    path, manifest = pcap
    records, _ = pcapanalyze.load_records(path, "scapy")
    scans = pcapanalyze.detect_syn_scans(records)
    assert [(s["src"], s["dst"]) for s in scans] == [("10.77.10.66", "10.77.10.30")]
    assert scans[0]["distinct_ports"] == manifest["embedded"]["syn_scan"]["distinct_ports"]

    periodic = {(p["src"], p["qname"]): p for p in pcapanalyze.detect_periodic_dns(records)}
    beacon = periodic[("10.77.10.45", "update-check.orionlab-secure-login.test")]
    assert beacon["queries"] == 31 and 55 < beacon["interval_mean_s"] < 65
    heartbeat = periodic[("10.77.10.12", "hb.orionlab.test")]
    assert heartbeat["cv"] == 0  # periodicidade perfeita também ocorre em tráfego legítimo

    hosts = {l["src"] for l in pcapanalyze.detect_lookalike_lookups(records) if l["qname"] == "orionlab-secure-login.test"}
    assert hosts == {"10.77.10.101", "10.77.10.102", "10.77.10.103"}


def test_no_http_flow_to_lookalike_ip(pcap):
    records, _ = pcapanalyze.load_records(pcap[0], "scapy")
    assert all(f["dst"] != "203.0.113.77" for f in pcapanalyze.summarize_flows(records))


@pytest.mark.skipif(not HAS_TSHARK, reason="tshark não instalado")
def test_pyshark_and_scapy_engines_agree(pcap):
    ev_py, used_py = pcapanalyze.analyze(pcap[0], "pyshark")
    ev_sc, used_sc = pcapanalyze.analyze(pcap[0], "scapy")
    assert (used_py, used_sc) == ("pyshark", "scapy")
    key = lambda evs: sorted(json.dumps(e, sort_keys=True) for e in evs)
    assert key(ev_py) == key(ev_sc)
