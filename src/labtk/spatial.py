"""Análise espacial SIMULADA: três sensores virtuais, RSSI fictício e trilateração.

Cada sensor roda em um container, simula medições de intensidade de sinal (RSSI) de um
emissor fictício com o modelo log-distância + ruído gaussiano, e as expõe por HTTP. O
agregador converte RSSI em distância e estima uma posição por mínimos quadrados.

Nada aqui rastreia pessoas ou dispositivos reais: é uma grade de metros inventada.
A lição é epistemológica — precisão matemática não é certeza investigativa.
"""
from __future__ import annotations

import json
import math
import os
import random
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

import numpy as np

from .common import ANALYSIS_START, SPATIAL_DIR, at, make_event

DEFAULT_PROPAGATION = {"p0_dbm_at_1m": -40.0, "path_loss_exponent": 2.7, "sigma_db": 2.0}


@dataclass(frozen=True)
class Sensor:
    id: str
    x: float
    y: float


def load_scenario() -> dict[str, Any]:
    return json.loads((SPATIAL_DIR / "scenario.json").read_text(encoding="utf-8"))


# --- Modelo físico ------------------------------------------------------------------
def distance(a: tuple[float, float], b: tuple[float, float]) -> float:
    return math.hypot(a[0] - b[0], a[1] - b[1])


def rssi_at(d: float, p0: float, n: float) -> float:
    return p0 - 10 * n * math.log10(max(d, 0.1))


def rssi_to_distance(rssi: float, p0: float, n: float) -> float:
    return 10 ** ((p0 - rssi) / (10 * n))


def simulate_samples(sensor: Sensor, emitter: tuple[float, float], samples: int, rng: random.Random, prop: dict[str, float]) -> list[float]:
    base = rssi_at(distance((sensor.x, sensor.y), emitter), prop["p0_dbm_at_1m"], prop["path_loss_exponent"])
    return [round(base + rng.gauss(0, prop["sigma_db"]), 2) for _ in range(samples)]


# --- Trilateração ---------------------------------------------------------------------
def trilaterate(anchors: list[tuple[float, float]], dists: list[float], iterations: int = 25) -> tuple[float, float, float]:
    """Mínimos quadrados linearizado + refinamento Gauss-Newton. Retorna (x, y, resíduo RMS)."""
    (x1, y1), d1 = anchors[0], dists[0]
    a = np.array([[2 * (x - x1), 2 * (y - y1)] for x, y in anchors[1:]], dtype=float)
    b = np.array([d1 ** 2 - d ** 2 + x ** 2 - x1 ** 2 + y ** 2 - y1 ** 2 for (x, y), d in zip(anchors[1:], dists[1:])], dtype=float)
    p = np.linalg.lstsq(a, b, rcond=None)[0]
    pts, ds = np.array(anchors, dtype=float), np.array(dists, dtype=float)
    for _ in range(iterations):
        diff = p - pts
        rng_ = np.maximum(np.linalg.norm(diff, axis=1), 1e-9)
        jac = diff / rng_[:, None]
        step = np.linalg.lstsq(jac, ds - rng_, rcond=None)[0]
        p = p + step
        if np.linalg.norm(step) < 1e-6:
            break
    resid = np.linalg.norm(p - pts, axis=1) - ds
    return float(p[0]), float(p[1]), float(math.sqrt(float(np.mean(resid ** 2))))


def estimate(readings: list[dict[str, Any]], prop: dict[str, float]) -> dict[str, Any]:
    anchors = [(r["position"]["x"], r["position"]["y"]) for r in readings]
    dists = [rssi_to_distance(r["mean_rssi"], prop["p0_dbm_at_1m"], prop["path_loss_exponent"]) for r in readings]
    x, y, rms = trilaterate(anchors, dists)
    return {"x": round(x, 2), "y": round(y, 2), "residual_rms_m": round(rms, 2), "distances_m": [round(d, 2) for d in dists]}


def sensitivity(sensors: list[Sensor], emitter: tuple[float, float], prop: dict[str, float], samples: int,
                sigmas: tuple[float, ...] = (0.0, 1.0, 2.0, 4.0, 6.0, 8.0), runs: int = 300, seed: int = 7) -> list[dict[str, float]]:
    """Monte Carlo: como o erro de posição cresce com o ruído do sinal?"""
    rng_np = np.random.default_rng(seed)
    anchors = [(s.x, s.y) for s in sensors]
    out = []
    for sigma in sigmas:
        errs = []
        for _ in range(runs):
            dists = []
            for s in sensors:
                base = rssi_at(distance((s.x, s.y), emitter), prop["p0_dbm_at_1m"], prop["path_loss_exponent"])
                mean = base + rng_np.normal(0, sigma / math.sqrt(samples)) if sigma else base
                dists.append(rssi_to_distance(mean, prop["p0_dbm_at_1m"], prop["path_loss_exponent"]))
            x, y, _ = trilaterate(anchors, dists)
            errs.append(distance((x, y), emitter))
        out.append({"sigma_db": sigma, "p50_m": round(float(np.percentile(errs, 50)), 2), "p95_m": round(float(np.percentile(errs, 95)), 2)})
    return out


# --- Servidor do sensor (roda em cada container) ---------------------------------------
def serve_sensor() -> None:
    sensor = Sensor(os.environ["SENSOR_ID"], float(os.environ["SENSOR_X"]), float(os.environ["SENSOR_Y"]))
    emitter = (float(os.environ["EMITTER_X"]), float(os.environ["EMITTER_Y"]))
    prop = {
        "p0_dbm_at_1m": float(os.environ.get("P0_DBM", DEFAULT_PROPAGATION["p0_dbm_at_1m"])),
        "path_loss_exponent": float(os.environ.get("PATH_LOSS_EXPONENT", DEFAULT_PROPAGATION["path_loss_exponent"])),
        "sigma_db": float(os.environ.get("SIGMA_DB", DEFAULT_PROPAGATION["sigma_db"])),
    }

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            url = urlparse(self.path)
            if url.path == "/health":
                return self._send({"status": "ok", "sensor": sensor.id})
            if url.path == "/rssi":
                q = parse_qs(url.query)
                n = max(1, min(int(q.get("n", ["20"])[0]), 500))
                seed = q.get("seed", ["0"])[0]
                samples = simulate_samples(sensor, emitter, n, random.Random(f"{seed}:{sensor.id}"), prop)
                return self._send({
                    "sensor_id": sensor.id, "position": {"x": sensor.x, "y": sensor.y, "unit": "m"},
                    "samples": samples, "mean_rssi": round(sum(samples) / len(samples), 2), "unit": "dBm", "synthetic": True,
                })
            self._send({"error": "not found"}, 404)

        def _send(self, payload: dict[str, Any], code: int = 200) -> None:
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            pass

    port = int(os.environ.get("PORT", "8000"))
    print(f"[sensor] {sensor.id} em ({sensor.x}, {sensor.y}) escutando em :{port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


# --- Agregador --------------------------------------------------------------------------
def fetch_readings(urls: list[str], n: int, seed: int) -> list[dict[str, Any]]:
    out = []
    for base in urls:
        with urllib.request.urlopen(f"{base.rstrip('/')}/rssi?n={n}&seed={seed}", timeout=5) as resp:  # noqa: S310
            out.append(json.loads(resp.read()))
    return out


def offline_readings(scn: dict[str, Any], n: int, seed: int) -> list[dict[str, Any]]:
    prop, emitter = scn["propagation"], (scn["emitter_ground_truth"]["x"], scn["emitter_ground_truth"]["y"])
    out = []
    for s in scn["sensors"]:
        sensor = Sensor(s["id"], s["x"], s["y"])
        samples = simulate_samples(sensor, emitter, n, random.Random(f"{seed}:{sensor.id}"), prop)
        out.append({"sensor_id": sensor.id, "position": {"x": sensor.x, "y": sensor.y, "unit": "m"},
                    "samples": samples, "mean_rssi": round(sum(samples) / len(samples), 2), "unit": "dBm", "synthetic": True})
    return out


def run(urls: list[str] | None = None, offline: bool = False, n: int = 20, seed: int = 42) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    scn = load_scenario()
    prop = scn["propagation"]
    readings = offline_readings(scn, n, seed) if (offline or not urls) else fetch_readings(urls, n, seed)
    est = estimate(readings, prop)
    truth = (scn["emitter_ground_truth"]["x"], scn["emitter_ground_truth"]["y"])
    err = round(distance((est["x"], est["y"]), truth), 2)
    sensors = [Sensor(r["sensor_id"], r["position"]["x"], r["position"]["y"]) for r in readings]
    sens = sensitivity(sensors, truth, prop, n)
    margin = next((s["p95_m"] for s in sens if s["sigma_db"] == prop["sigma_db"]), sens[-1]["p95_m"])

    events: list[dict[str, Any]] = []
    for i, r in enumerate(readings):
        events.append(make_event(
            "spatial.rssi", at(ANALYSIS_START, 1800 + i * 5),
            f"{r['sensor_id']} mediu RSSI médio de {r['mean_rssi']} dBm ({len(r['samples'])} amostras sintéticas)",
            confidence="medium", sensor_id=r["sensor_id"], sensor_position=r["position"],
            rssi={"mean_dbm": r["mean_rssi"], "samples": len(r["samples"])},
            fact_time=at(ANALYSIS_START, 1800).strftime("%Y-%m-%dT%H:%M:%SZ"),
        ))
    events.append(make_event(
        "spatial.trilateration", at(ANALYSIS_START, 1830),
        f"Trilateração estimou o emissor em ({est['x']}, {est['y']}) m, margem p95 ≈ {margin} m (σ={prop['sigma_db']} dB)",
        evidence="inference", confidence="medium",
        estimate={"x": est["x"], "y": est["y"], "unit": "m"}, residual_rms_m=est["residual_rms_m"],
        error_vs_ground_truth_m=err, p95_margin_m=margin, sensitivity=sens, propagation=prop,
        fact_time=at(ANALYSIS_START, 1800).strftime("%Y-%m-%dT%H:%M:%SZ"),
    ))
    return events, {"estimate": est, "error_m": err, "margin_p95_m": margin, "sensitivity": sens, "readings": readings}


if __name__ == "__main__":
    serve_sensor()
