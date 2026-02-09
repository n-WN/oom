#!/usr/bin/env python3
"""CPU+Memory stressor using Z3 with built-in parallel settings.

This process is intentionally heavy and is meant for watchdog kill testing.
"""

from __future__ import annotations

import argparse
import os
import random
import signal
import sys
import time
from typing import List

import psutil
import z3

STOP = False


def on_stop(_signum: int, _frame: object) -> None:
    global STOP
    STOP = True


def configure_z3_parallel(threads: int) -> None:
    # Built-in Z3 parallel controls.
    z3.set_param("parallel.enable", True)
    z3.set_param("parallel.threads.max", threads)
    z3.set_param("smt.threads", threads)
    z3.set_param("sat.threads", threads)


def allocate_memory(target_mb: int, chunk_mb: int, pause_s: float) -> List[bytearray]:
    blocks: List[bytearray] = []
    target_bytes = max(0, target_mb) * 1024 * 1024
    chunk_bytes = max(1, chunk_mb) * 1024 * 1024

    allocated = 0
    while allocated < target_bytes and not STOP:
        block = bytearray(chunk_bytes)
        # Touch each page so memory is committed by OS.
        for i in range(0, len(block), 4096):
            block[i] = (i // 4096) & 0xFF
        blocks.append(block)
        allocated += chunk_bytes
        if pause_s > 0:
            time.sleep(pause_s)

    return blocks


def make_hard_sat_solver(vars_count: int, clauses_count: int, seed: int, timeout_ms: int) -> z3.Solver:
    rnd = random.Random(seed)
    xs = [z3.Bool(f"b_{i}") for i in range(vars_count)]

    s = z3.Solver()
    s.set("timeout", timeout_ms)

    # Random 3-SAT near phase transition can be computationally intense.
    for _ in range(clauses_count):
        a = rnd.randrange(vars_count)
        b = rnd.randrange(vars_count)
        c = rnd.randrange(vars_count)
        la = xs[a] if rnd.getrandbits(1) else z3.Not(xs[a])
        lb = xs[b] if rnd.getrandbits(1) else z3.Not(xs[b])
        lc = xs[c] if rnd.getrandbits(1) else z3.Not(xs[c])
        s.add(z3.Or(la, lb, lc))

    # Add a balancing pseudo-boolean pressure to make search less trivial.
    target_true = int(vars_count * 0.48)
    s.add(z3.PbEq([(x, 1) for x in xs], target_true))
    return s


def main() -> int:
    parser = argparse.ArgumentParser(description="Z3 multicore CPU+memory stressor")
    parser.add_argument("--threads", type=int, default=max(2, psutil.cpu_count(logical=True) or 2))
    parser.add_argument("--memory-mb", type=int, default=1024)
    parser.add_argument("--memory-chunk-mb", type=int, default=32)
    parser.add_argument("--memory-alloc-pause-ms", type=int, default=10)
    parser.add_argument("--vars", type=int, default=2200)
    parser.add_argument("--clauses", type=int, default=9200)
    parser.add_argument("--check-timeout-ms", type=int, default=400)
    parser.add_argument("--report-interval", type=float, default=1.0)
    parser.add_argument("--tag", default="oom-z3-stress")
    args = parser.parse_args()

    signal.signal(signal.SIGINT, on_stop)
    signal.signal(signal.SIGTERM, on_stop)

    configure_z3_parallel(max(1, args.threads))

    pid = os.getpid()
    print(
        f"[z3-stress] pid={pid} tag={args.tag} threads={args.threads} "
        f"memory_mb={args.memory_mb} vars={args.vars} clauses={args.clauses}",
        flush=True,
    )

    blocks = allocate_memory(
        target_mb=args.memory_mb,
        chunk_mb=args.memory_chunk_mb,
        pause_s=max(0.0, args.memory_alloc_pause_ms / 1000.0),
    )
    print(f"[z3-stress] memory blocks={len(blocks)}", flush=True)

    rounds = 0
    last_report = time.monotonic()
    proc = psutil.Process(pid)

    while not STOP:
        seed = int(time.time() * 1000) ^ rounds
        s = make_hard_sat_solver(
            vars_count=args.vars,
            clauses_count=args.clauses,
            seed=seed,
            timeout_ms=max(1, args.check_timeout_ms),
        )
        _ = s.check()
        rounds += 1

        now = time.monotonic()
        if now - last_report >= max(0.2, args.report_interval):
            try:
                rss_mb = proc.memory_info().rss / 1024 / 1024
                cpu = proc.cpu_percent(interval=None)
            except psutil.Error:
                rss_mb = -1
                cpu = -1
            print(f"[z3-stress] rounds={rounds} rss_mb={rss_mb:.1f} cpu%={cpu:.1f}", flush=True)
            last_report = now

    print("[z3-stress] stop requested", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
