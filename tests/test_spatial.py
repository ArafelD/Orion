import random

import pytest

from labtk import spatial

PROP = {"p0_dbm_at_1m": -40.0, "path_loss_exponent": 2.7, "sigma_db": 2.0}
ANCHORS = [(0.0, 0.0), (50.0, 0.0), (25.0, 43.0)]


def test_rssi_distance_roundtrip():
    for d in (1, 5, 25, 60):
        assert spatial.rssi_to_distance(spatial.rssi_at(d, -40, 2.7), -40, 2.7) == pytest.approx(d, rel=1e-9)


def test_trilateration_is_exact_without_noise():
    truth = (21.0, 14.5)
    dists = [spatial.distance(a, truth) for a in ANCHORS]
    x, y, rms = spatial.trilaterate(ANCHORS, dists)
    assert (x, y) == pytest.approx(truth, abs=1e-6) and rms < 1e-6


def test_sensor_samples_are_deterministic_per_seed():
    s = spatial.Sensor("sensor-a", 0, 0)
    a = spatial.simulate_samples(s, (21, 14.5), 10, random.Random("42:sensor-a"), PROP)
    b = spatial.simulate_samples(s, (21, 14.5), 10, random.Random("42:sensor-a"), PROP)
    assert a == b


def test_error_grows_with_noise():
    sensors = [spatial.Sensor(f"s{i}", *a) for i, a in enumerate(ANCHORS)]
    sens = spatial.sensitivity(sensors, (21.0, 14.5), PROP, samples=20, runs=150)
    p95 = [row["p95_m"] for row in sens]
    assert p95[0] == 0 and p95 == sorted(p95)


def test_offline_run_reports_margin_and_precision_caveat():
    events, res = spatial.run(offline=True)
    assert res["error_m"] < 8
    tri = [e for e in events if e["event"]["dataset"] == "spatial.trilateration"][0]
    assert tri["lab"]["evidence_type"] == "inference" and tri["lab"]["p95_margin_m"] > 0
