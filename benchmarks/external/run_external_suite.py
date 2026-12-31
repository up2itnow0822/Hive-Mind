from __future__ import annotations

import argparse
import datetime
import json
import os
import pathlib
import platform
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

import httpx

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from beam_eval import run_beam_benchmark  # noqa: E402
from locomo_eval import run_locomo_benchmark  # noqa: E402
from longmemeval_eval import run_longmemeval_benchmark  # noqa: E402
from state_token_eval import run_state_token_benchmark  # noqa: E402


@dataclass(frozen=True)
class SuiteConfig:
    hived_bin: pathlib.Path
    embedder: str
    cache_dir: pathlib.Path
    offline: bool
    locomo_per_cat: int
    lme_per_type: int
    lme_abstention: int
    output_path: pathlib.Path


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_ready(base_url: str, timeout_s: float = 45.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            if httpx.get(f"{base_url}/health", timeout=1.0).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"hived failed to become ready at {base_url}")


@contextmanager
def run_hived(
    hived_bin: pathlib.Path,
    *,
    embedder: str = "onnx:all-minilm-l6-v2",
    no_blood_ffi: bool = False,
) -> Iterator[tuple[str, dict[str, Any]]]:
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="hive_ext_bench_") as tmpdir:
        db_path = pathlib.Path(tmpdir) / "bench.db"
        cmd = [
            str(hived_bin), "--host", "127.0.0.1", "--port", str(port),
            "--db", str(db_path), "--embedder", embedder, "--gossip-interval-secs", "0",
        ]
        env = None
        if no_blood_ffi:
            cmd.append("--no-blood-ffi")
            env = {**os.environ, "HIVE_NO_BLOOD_FFI": "1"}
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        try:
            _wait_ready(base_url)
            blood_status = httpx.get(f"{base_url}/v1/blood/status", timeout=5.0).json()
            yield base_url, blood_status
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def _build_report(
    cfg: SuiteConfig,
    protocol: dict[str, Any],
    daemon_status: tuple[dict[str, Any], dict[str, Any]],
    executed: dict[str, Any],
    total_s: float,
) -> dict[str, Any]:
    blood_st, rust_st = daemon_status
    hived_label = (
        str(cfg.hived_bin.relative_to(REPO_ROOT))
        if cfg.hived_bin.is_relative_to(REPO_ROOT)
        else str(cfg.hived_bin)
    )
    return {
        "schema_version": protocol["schema_version"],
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "host": {
            "os": platform.system().lower(),
            "arch": platform.machine().lower(),
            "python": platform.python_version(),
        },
        "model_stack": {
            "hived_binary": hived_label,
            "embedder_model": cfg.embedder,
            "embedder_dim": 384 if "minilm" in cfg.embedder else 64,
            "tokenizer": "tiktoken_cl100k_base",
            "blood_ffi_status": {
                "enabled": blood_st.get("enabled"),
                "active_backend": blood_st.get("active_backend"),
                "protocol": blood_st.get("protocol"),
                "self_test_passed": blood_st.get("self_test_passed"),
                "blood_compiler_version": blood_st.get("blood_compiler_version"),
            },
            "no_blood_ffi_status": {
                "enabled": rust_st.get("enabled"),
                "active_backend": rust_st.get("active_backend"),
                "fallback_reason": rust_st.get("fallback_reason"),
                "note": "With HIVE_NO_BLOOD_FFI=1 / --no-blood-ffi, C-ABI staticlib FFI is disabled; prefer_blood=false arms run pure Rust scoring.",
            },
        },
        "total_elapsed_s": total_s,
        "executed_benchmarks": executed,
        "literature_reference": protocol["literature_reference"],
    }


def run_suite(cfg: SuiteConfig) -> dict[str, Any]:
    protocol = json.loads((HERE / "protocol.json").read_text(encoding="utf-8"))
    t_start = time.perf_counter()

    with (
        run_hived(cfg.hived_bin, embedder=cfg.embedder, no_blood_ffi=False) as (b_url, blood_st),
        run_hived(cfg.hived_bin, embedder=cfg.embedder, no_blood_ffi=True) as (r_url, rust_st),
    ):
        locomo_res = run_locomo_benchmark(
            b_url, r_url, cfg.cache_dir, offline=cfg.offline, per_category=cfg.locomo_per_cat
        )

    with (
        run_hived(cfg.hived_bin, embedder=cfg.embedder, no_blood_ffi=False) as (b_url, _),
        run_hived(cfg.hived_bin, embedder=cfg.embedder, no_blood_ffi=True) as (r_url, _),
    ):
        lme_res = run_longmemeval_benchmark(
            b_url, r_url, cfg.cache_dir,
            offline=cfg.offline, per_type=cfg.lme_per_type, abstention_count=cfg.lme_abstention,
        )

    with (
        run_hived(cfg.hived_bin, embedder=cfg.embedder, no_blood_ffi=False) as (b_url, _),
        run_hived(cfg.hived_bin, embedder=cfg.embedder, no_blood_ffi=True) as (r_url, _),
    ):
        beam_res = run_beam_benchmark(b_url, r_url)

    with run_hived(cfg.hived_bin, embedder=cfg.embedder, no_blood_ffi=False) as (b_url, _):
        state_res = run_state_token_benchmark(b_url)

    executed = {
        "locomo": locomo_res,
        "longmemeval": lme_res,
        "beam": beam_res,
        "state_token": state_res,
    }
    report = _build_report(cfg, protocol, (blood_st, rust_st), executed, round(time.perf_counter() - t_start, 2))
    cfg.output_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run HIVE MIND external industry benchmark suite.")
    parser.add_argument("--hived", type=pathlib.Path, default=REPO_ROOT / "target" / "release" / "hived")
    parser.add_argument("--embedder", default="onnx:all-minilm-l6-v2")
    parser.add_argument(
        "--cache-dir", type=pathlib.Path, default=pathlib.Path(tempfile.gettempdir()) / "hive_ext_bench_cache"
    )
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--locomo-per-cat", type=int, default=20)
    parser.add_argument("--lme-per-type", type=int, default=5)
    parser.add_argument("--lme-abstention", type=int, default=5)
    parser.add_argument("--output", type=pathlib.Path, default=HERE / "sota-external-results.json")
    args = parser.parse_args()

    if not args.hived.exists():
        raise SystemExit(f"hived binary not found at {args.hived}")

    cfg = SuiteConfig(
        hived_bin=args.hived,
        embedder=args.embedder,
        cache_dir=args.cache_dir,
        offline=args.offline,
        locomo_per_cat=args.locomo_per_cat,
        lme_per_type=args.lme_per_type,
        lme_abstention=args.lme_abstention,
        output_path=args.output,
    )
    report = run_suite(cfg)
    print(f"Wrote {args.output} in {report['total_elapsed_s']}s")
    for name, section in report["executed_benchmarks"].items():
        print(f"  - {name}: origin={section['provenance']['dataset_origin']}")


if __name__ == "__main__":
    main()
