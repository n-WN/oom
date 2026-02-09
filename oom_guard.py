#!/usr/bin/env python3
"""oom_guard.py

A macOS background watchdog that monitors heavy system degradation and can
automatically clean up runaway processes.
"""

from __future__ import annotations

import argparse
import ctypes
import logging
import os
import re
import signal
import statistics
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple, TypedDict

try:
    import psutil
except ImportError as exc:  # pragma: no cover - startup guard
    print(
        "Missing dependency: psutil. Install with: python3 -m pip install psutil",
        file=sys.stderr,
    )
    raise SystemExit(2) from exc


APP_NAME = "OOM Guard"
APP_LABEL = "com.oom.guard"

QQ_PROCESS_NAMES = {
    "qq",
    "tencent qq",
}

WECHAT_PROCESS_NAMES = {
    "wechat",
    "wechat helper",
    "wechatapp",
    "微信",
}

QQ_CMD_MARKERS = (
    "qq.app",
    "com.tencent.mobileqq",
    "com.tencent.qq",
)

WECHAT_CMD_MARKERS = (
    "wechat.app",
    "com.tencent.xinwechat",
    "com.tencent.wechat",
    "weixin.app",
    "微信.app",
)

CRITICAL_NAME_EXCLUDES = {
    "kernel_task",
    "launchd",
    "WindowServer",
    "syslogd",
    "notifyd",
    "mds",
    "distnoted",
    "runningboardd",
    "logd",
    "powerd",
    "trustd",
    "securityd",
}

PSEUDO_FS_TYPES = {
    "autofs",
    "devfs",
    "procfs",
    "tmpfs",
    "volfs",
}

NET_IFACE_EXCLUDE_PREFIXES = (
    "lo",
    "utun",
    "gif",
    "stf",
    "awdl",
    "llw",
    "anpi",
    "p2p",
    "bridge",
    "ipsec",
    "vmenet",
    "XHC",
)


@dataclass
class GuardConfig:
    poll_interval_seconds: float = 0.5
    cpu_check_interval_seconds: float = 0.5
    memory_check_interval_seconds: float = 0.5
    disk_check_interval_seconds: float = 0.5
    network_check_interval_seconds: float = 0.5
    cpu_core_full_threshold: float = 99.0
    cpu_full_duration_seconds: int = 10
    ram_full_threshold: float = 0.97
    ram_full_duration_seconds: int = 6
    swap_full_threshold: float = 0.95
    disk_full_threshold: float = 0.999
    disk_free_low_gb: float = 0.0
    disk_full_duration_seconds: int = 10
    disk_partition_refresh_seconds: float = 30.0
    net_block_retrans_per_sec: int = 220
    net_block_drop_per_sec: int = 120
    net_block_errdrop_per_sec: int = 120
    net_block_min_packets_per_sec: int = 20
    net_block_errdrop_ratio: float = 0.02
    net_block_retrans_ratio: float = 0.05
    net_block_duration_seconds: int = 5
    net_use_netstat: bool = True
    net_netstat_interval_seconds: float = 10.0
    net_ewma_alpha: float = 0.2
    net_dynamic_multiplier: float = 4.0
    priority_set_qos_interactive: bool = True
    priority_target_nice: int = -10
    cleanup_target_regex: str = ""
    cleanup_kill_qq_wechat: bool = True
    decision_timeout_seconds: int = 3
    trigger_cooldown_seconds: int = 120
    ignore_duration_seconds: int = 60


@dataclass
class PsutilNetCounter:
    errdrop: int
    packets: int
    scope: str
    interfaces: int
    ts: float


@dataclass
class NetstatCounter:
    retrans: int
    drop: int
    ts: float


class NetSample(TypedDict):
    scope: str
    max_retrans_per_s: float
    max_drop_per_s: float
    max_errdrop_per_s: float
    max_packets_per_s: float
    max_errdrop_ratio: float
    p95_retrans_per_s: float
    p95_drop_per_s: float
    p95_errdrop_per_s: float


class DiskStatus(TypedDict):
    mountpoint: str
    percent: float
    free_gb: float
    total_gb: float


class SystemProfile(TypedDict):
    cpu_logical: int
    cpu_physical: int
    cpu_now_per_core: List[float]
    loadavg: Tuple[float, float, float]
    memory_percent: float
    memory_available_gb: float
    swap_percent: float
    swap_total_gb: float
    swap_used_gb: float
    disks: List[DiskStatus]
    top_cpu: List[Tuple[int, float, float, str]]
    top_mem: List[Tuple[int, float, float, str]]
    network: NetSample
    sample_seconds: int
    net_use_netstat: bool


def env_float(name: str, default: float) -> float:
    val = os.getenv(name)
    if val is None:
        return default
    try:
        return float(val)
    except ValueError:
        logging.warning("Invalid float for %s=%r; using default %s", name, val, default)
        return default


def env_int(name: str, default: int) -> int:
    val = os.getenv(name)
    if val is None:
        return default
    try:
        return int(val)
    except ValueError:
        logging.warning("Invalid int for %s=%r; using default %s", name, val, default)
        return default


def env_bool(name: str, default: bool) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    normalized = val.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    logging.warning("Invalid bool for %s=%r; using default %s", name, val, default)
    return default


def env_str(name: str, default: str) -> str:
    val = os.getenv(name)
    if val is None:
        return default
    return val


def load_config() -> GuardConfig:
    return GuardConfig(
        poll_interval_seconds=env_float("OOM_POLL_INTERVAL_SECONDS", 0.5),
        cpu_check_interval_seconds=env_float("OOM_CPU_CHECK_INTERVAL_SECONDS", 0.5),
        memory_check_interval_seconds=env_float("OOM_MEMORY_CHECK_INTERVAL_SECONDS", 0.5),
        disk_check_interval_seconds=env_float("OOM_DISK_CHECK_INTERVAL_SECONDS", 0.5),
        network_check_interval_seconds=env_float("OOM_NETWORK_CHECK_INTERVAL_SECONDS", 0.5),
        cpu_core_full_threshold=env_float("OOM_CPU_CORE_FULL_THRESHOLD", 99.0),
        cpu_full_duration_seconds=env_int("OOM_CPU_FULL_DURATION_SECONDS", 10),
        ram_full_threshold=env_float("OOM_RAM_FULL_THRESHOLD", 0.97),
        ram_full_duration_seconds=env_int("OOM_RAM_FULL_DURATION_SECONDS", 6),
        swap_full_threshold=env_float("OOM_SWAP_FULL_THRESHOLD", 0.95),
        disk_full_threshold=env_float("OOM_DISK_FULL_THRESHOLD", 0.999),
        disk_free_low_gb=env_float("OOM_DISK_FREE_LOW_GB", 0.0),
        disk_full_duration_seconds=env_int("OOM_DISK_FULL_DURATION_SECONDS", 10),
        disk_partition_refresh_seconds=env_float("OOM_DISK_PARTITION_REFRESH_SECONDS", 30.0),
        net_block_retrans_per_sec=env_int("OOM_NET_BLOCK_RETRANS_PER_SEC", 220),
        net_block_drop_per_sec=env_int("OOM_NET_BLOCK_DROP_PER_SEC", 120),
        net_block_errdrop_per_sec=env_int("OOM_NET_BLOCK_ERRDROP_PER_SEC", 120),
        net_block_min_packets_per_sec=env_int("OOM_NET_BLOCK_MIN_PACKETS_PER_SEC", 20),
        net_block_errdrop_ratio=env_float("OOM_NET_BLOCK_ERRDROP_RATIO", 0.02),
        net_block_retrans_ratio=env_float("OOM_NET_BLOCK_RETRANS_RATIO", 0.05),
        net_block_duration_seconds=env_int("OOM_NET_BLOCK_DURATION_SECONDS", 5),
        net_use_netstat=env_bool("OOM_NET_USE_NETSTAT", True),
        net_netstat_interval_seconds=env_float("OOM_NET_NETSTAT_INTERVAL_SECONDS", 10.0),
        net_ewma_alpha=env_float("OOM_NET_EWMA_ALPHA", 0.2),
        net_dynamic_multiplier=env_float("OOM_NET_DYNAMIC_MULTIPLIER", 4.0),
        priority_set_qos_interactive=env_bool("OOM_PRIORITY_SET_QOS_INTERACTIVE", True),
        priority_target_nice=env_int("OOM_PRIORITY_TARGET_NICE", -10),
        cleanup_target_regex=env_str("OOM_CLEANUP_TARGET_REGEX", ""),
        cleanup_kill_qq_wechat=env_bool("OOM_CLEANUP_KILL_QQ_WECHAT", True),
        decision_timeout_seconds=env_int("OOM_DECISION_TIMEOUT_SECONDS", 3),
        trigger_cooldown_seconds=env_int("OOM_TRIGGER_COOLDOWN_SECONDS", 120),
        ignore_duration_seconds=env_int("OOM_IGNORE_DURATION_SECONDS", 60),
    )


def setup_logging() -> None:
    log_path = os.getenv("OOM_GUARD_LOG", str(Path.home() / "Library/Logs/oom-guard.log"))
    Path(log_path).parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[
            logging.FileHandler(log_path),
            logging.StreamHandler(sys.stdout),
        ],
    )
    logging.info("%s starting, log=%s", APP_NAME, log_path)


def run_cmd(cmd: Sequence[str]) -> str:
    return subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True)


def elevate_thread_qos_interactive() -> None:
    # macOS qos classes: USER_INTERACTIVE = 0x21.
    qos_user_interactive = 0x21
    try:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        fn = libc.pthread_set_qos_class_self_np
        fn.argtypes = [ctypes.c_uint, ctypes.c_int]
        fn.restype = ctypes.c_int
        rc = int(fn(qos_user_interactive, 0))
    except Exception as exc:
        logging.warning("Set thread QoS interactive failed: %s", exc)
        return

    if rc == 0:
        logging.info("Thread QoS elevated: USER_INTERACTIVE")
    else:
        logging.warning("Set thread QoS interactive failed, rc=%s", rc)


def elevate_process_priority(target_nice: int) -> None:
    pid = os.getpid()
    try:
        proc = psutil.Process(pid)
        current_nice = int(proc.nice())
    except (psutil.Error, ValueError) as exc:
        logging.warning("Unable to read process nice: %s", exc)
        return

    if current_nice <= target_nice:
        logging.info("Priority already elevated: nice=%s target=%s", current_nice, target_nice)
        return

    applied = False
    try:
        proc.nice(target_nice)
        applied = True
    except (psutil.AccessDenied, psutil.Error) as exc:
        logging.warning("psutil.nice(%s) failed: %s", target_nice, exc)

    if not applied:
        try:
            run_cmd(["/usr/bin/renice", "-n", str(target_nice), "-p", str(pid)])
            applied = True
        except Exception as exc:
            logging.warning("renice to %s failed: %s", target_nice, exc)

    try:
        final_nice = int(psutil.Process(pid).nice())
    except (psutil.Error, ValueError) as exc:
        logging.warning("Unable to verify final nice value: %s", exc)
        return

    if final_nice <= target_nice:
        logging.info("Priority elevated: nice=%s", final_nice)
        return

    logging.warning(
        "Priority elevate request target=%s not fully applied, current nice=%s. "
        "Consider running as privileged launch daemon if stricter priority is required.",
        target_nice,
        final_nice,
    )


def parse_netstat_value(text: str, patterns: Sequence[str]) -> int:
    total = 0
    for pattern in patterns:
        for match in re.finditer(pattern, text, flags=re.IGNORECASE):
            try:
                total += int(match.group(1))
            except (ValueError, IndexError):
                continue
    return total


def is_excluded_interface(name: str) -> bool:
    lowered = name.lower()
    return any(lowered.startswith(prefix.lower()) for prefix in NET_IFACE_EXCLUDE_PREFIXES)


def read_psutil_network_counter() -> Optional[PsutilNetCounter]:
    now = time.time()
    try:
        pernic = psutil.net_io_counters(pernic=True, nowrap=True)
    except Exception as exc:
        logging.warning("Failed reading psutil pernic counters: %s", exc)
        pernic = {}

    errdrop_nonloop = 0
    packets_nonloop = 0
    iface_count = 0
    for name, st in pernic.items():
        if is_excluded_interface(name):
            continue
        iface_count += 1
        errdrop_nonloop += int(st.errin + st.errout + st.dropin + st.dropout)
        packets_nonloop += int(st.packets_sent + st.packets_recv)

    if iface_count > 0 and packets_nonloop > 0:
        return PsutilNetCounter(
            errdrop=errdrop_nonloop,
            packets=packets_nonloop,
            scope="nonloop",
            interfaces=iface_count,
            ts=now,
        )

    try:
        total = psutil.net_io_counters(nowrap=True)
    except Exception as exc:
        logging.warning("Failed reading psutil total net counters: %s", exc)
        return None

    return PsutilNetCounter(
        errdrop=int(total.errin + total.errout + total.dropin + total.dropout),
        packets=int(total.packets_sent + total.packets_recv),
        scope="global",
        interfaces=0,
        ts=now,
    )


def read_netstat_counter() -> Optional[NetstatCounter]:
    now = time.time()
    try:
        tcp = run_cmd(["/usr/sbin/netstat", "-s", "-p", "tcp"])
        ip = run_cmd(["/usr/sbin/netstat", "-s", "-p", "ip"])
        udp = run_cmd(["/usr/sbin/netstat", "-s", "-p", "udp"])
    except Exception as exc:
        logging.warning("Failed reading netstat: %s", exc)
        return None

    retrans = parse_netstat_value(
        tcp,
        (
            r"(\d+)\s+segments retransmitted",
            r"(\d+)\s+retransmitted packets",
            r"(\d+)\s+packets retransmitted",
        ),
    )
    drop = (
        parse_netstat_value(
            ip,
            (
                r"(\d+)\s+packets dropped",
                r"(\d+)\s+dropped due to no memory",
                r"(\d+)\s+dropped due to resource shortage",
            ),
        )
        + parse_netstat_value(
            udp,
            (
                r"(\d+)\s+packet receive errors",
                r"(\d+)\s+dropped due to full socket buffers",
                r"(\d+)\s+packets dropped due to no socket",
            ),
        )
    )
    return NetstatCounter(retrans=retrans, drop=drop, ts=now)


class NetstatRateSampler:
    def __init__(self, interval_seconds: float) -> None:
        self.interval_seconds = max(1.0, float(interval_seconds))
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._last_counter: Optional[NetstatCounter] = None
        self._last_rate_ts = 0.0
        self._retrans_rate = 0.0
        self._drop_rate = 0.0

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, name="oom-netstat-sampler", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 1.0) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=timeout)

    def get_rates(self) -> Tuple[float, float, float]:
        with self._lock:
            age = max(0.0, time.time() - self._last_rate_ts) if self._last_rate_ts > 0 else float("inf")
            return self._retrans_rate, self._drop_rate, age

    def _run(self) -> None:
        while not self._stop_event.is_set():
            counter = read_netstat_counter()
            if counter is not None:
                with self._lock:
                    if self._last_counter is not None:
                        dt = max(counter.ts - self._last_counter.ts, 1e-6)
                        self._retrans_rate = max(0.0, (counter.retrans - self._last_counter.retrans) / dt)
                        self._drop_rate = max(0.0, (counter.drop - self._last_counter.drop) / dt)
                        self._last_rate_ts = counter.ts
                    self._last_counter = counter

            self._stop_event.wait(self.interval_seconds)


def sample_network_rates(seconds: int, use_netstat: bool = False) -> NetSample:
    points: List[Tuple[float, float, float, float, float]] = []
    last_ps = read_psutil_network_counter()
    if not last_ps:
        return {
            "scope": "unknown",
            "max_retrans_per_s": 0.0,
            "max_drop_per_s": 0.0,
            "max_errdrop_per_s": 0.0,
            "max_packets_per_s": 0.0,
            "max_errdrop_ratio": 0.0,
            "p95_retrans_per_s": 0.0,
            "p95_drop_per_s": 0.0,
            "p95_errdrop_per_s": 0.0,
        }
    last_ns = read_netstat_counter() if use_netstat else None

    for _ in range(max(1, seconds)):
        time.sleep(1)
        cur_ps = read_psutil_network_counter()
        if not cur_ps:
            continue
        dt = max(cur_ps.ts - last_ps.ts, 1e-6)
        errdrop_rate = max(0.0, (cur_ps.errdrop - last_ps.errdrop) / dt)
        packet_rate = max(0.0, (cur_ps.packets - last_ps.packets) / dt)
        errdrop_ratio = errdrop_rate / max(packet_rate, 1.0)

        retrans_rate = 0.0
        drop_rate = 0.0
        if use_netstat:
            cur_ns = read_netstat_counter()
            if cur_ns and last_ns:
                dt_ns = max(cur_ns.ts - last_ns.ts, 1e-6)
                retrans_rate = max(0.0, (cur_ns.retrans - last_ns.retrans) / dt_ns)
                drop_rate = max(0.0, (cur_ns.drop - last_ns.drop) / dt_ns)
                last_ns = cur_ns

        points.append((retrans_rate, drop_rate, errdrop_rate, packet_rate, errdrop_ratio))
        last_ps = cur_ps

    if not points:
        return {
            "scope": last_ps.scope,
            "max_retrans_per_s": 0.0,
            "max_drop_per_s": 0.0,
            "max_errdrop_per_s": 0.0,
            "max_packets_per_s": 0.0,
            "max_errdrop_ratio": 0.0,
            "p95_retrans_per_s": 0.0,
            "p95_drop_per_s": 0.0,
            "p95_errdrop_per_s": 0.0,
        }

    retrans = [p[0] for p in points]
    drop = [p[1] for p in points]
    errdrop = [p[2] for p in points]
    packets = [p[3] for p in points]
    ratios = [p[4] for p in points]
    return {
        "scope": last_ps.scope,
        "max_retrans_per_s": max(retrans),
        "max_drop_per_s": max(drop),
        "max_errdrop_per_s": max(errdrop),
        "max_packets_per_s": max(packets),
        "max_errdrop_ratio": max(ratios),
        "p95_retrans_per_s": statistics.quantiles(retrans, n=20)[-1] if len(retrans) >= 2 else retrans[0],
        "p95_drop_per_s": statistics.quantiles(drop, n=20)[-1] if len(drop) >= 2 else drop[0],
        "p95_errdrop_per_s": statistics.quantiles(errdrop, n=20)[-1] if len(errdrop) >= 2 else errdrop[0],
    }


def human_reason(reason: str, extra: str) -> str:
    return f"{APP_NAME}: 触发条件={reason}。{extra}".strip()


def escape_applescript_text(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def ask_user_action(reason_text: str, timeout_seconds: int) -> str:
    message = escape_applescript_text(reason_text)
    script = f'''
set promptText to "{message}"
try
    set resultRec to display dialog promptText buttons {{"忽略", "立即清理"}} default button "立即清理" giving up after {timeout_seconds} with title "{APP_NAME}"
    set didGiveUp to gave up of resultRec
    if didGiveUp then
        return "TIMEOUT"
    else
        return button returned of resultRec
    end if
on error number -128
    return "IGNORE"
on error
    return "TIMEOUT"
end try
'''
    try:
        out = run_cmd(["/usr/bin/osascript", "-e", script]).strip().upper()
    except Exception as exc:
        logging.warning("Notification dialog failed: %s", exc)
        return "TIMEOUT"

    if out == "忽略".upper() or out == "IGNORE":
        return "IGNORE"
    if out == "立即清理".upper() or out == "CLEAN":
        return "CLEAN"
    if out == "TIMEOUT":
        return "TIMEOUT"
    return "TIMEOUT"


def list_heavy_processes() -> List[Tuple[int, float, float, str]]:
    # pid, cpu%, rss_mb, command
    entries: List[Tuple[int, float, float, str]] = []
    try:
        # command includes full argv tail, allowing optional regex targeting in tests.
        output = run_cmd(["/bin/ps", "-A", "-o", "pid=,%cpu=,rss=,command="])
    except Exception as exc:
        logging.warning("ps command failed: %s", exc)
        return entries

    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 3)
        if len(parts) < 4:
            continue
        try:
            pid = int(parts[0])
            cpu = float(parts[1])
            rss_mb = float(parts[2]) / 1024.0
            command = parts[3]
        except ValueError:
            continue
        entries.append((pid, cpu, rss_mb, command))
    return entries


def list_disk_status() -> List[DiskStatus]:
    rows: List[DiskStatus] = []
    try:
        partitions = psutil.disk_partitions(all=False)
    except psutil.Error:
        return rows

    for part in partitions:
        if part.fstype in PSEUDO_FS_TYPES:
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError):
            continue
        rows.append(
            {
                "mountpoint": part.mountpoint,
                "percent": float(usage.percent),
                "free_gb": float(usage.free) / 1024.0 / 1024.0 / 1024.0,
                "total_gb": float(usage.total) / 1024.0 / 1024.0 / 1024.0,
            }
        )
    return rows


def gather_system_profile(sample_seconds: int, use_netstat: bool = False) -> SystemProfile:
    vm = psutil.virtual_memory()
    sw = psutil.swap_memory()
    load1, load5, load15 = os.getloadavg()
    cpu = psutil.cpu_percent(interval=1.0, percpu=True)

    heavy = list_heavy_processes()
    top_cpu = sorted(heavy, key=lambda x: x[1], reverse=True)[:10]
    top_mem = sorted(heavy, key=lambda x: x[2], reverse=True)[:10]
    disks = sorted(list_disk_status(), key=lambda x: x["percent"], reverse=True)
    net = sample_network_rates(seconds=max(1, sample_seconds), use_netstat=use_netstat)

    return {
        "cpu_logical": psutil.cpu_count(logical=True) or 0,
        "cpu_physical": psutil.cpu_count(logical=False) or 0,
        "cpu_now_per_core": cpu,
        "loadavg": (load1, load5, load15),
        "memory_percent": vm.percent,
        "memory_available_gb": vm.available / 1024.0 / 1024.0 / 1024.0,
        "swap_percent": sw.percent if sw.total > 0 else 0.0,
        "swap_total_gb": sw.total / 1024.0 / 1024.0 / 1024.0,
        "swap_used_gb": sw.used / 1024.0 / 1024.0 / 1024.0,
        "disks": disks,
        "top_cpu": top_cpu,
        "top_mem": top_mem,
        "network": net,
        "sample_seconds": sample_seconds,
        "net_use_netstat": use_netstat,
    }


def fmt_ratio(v: float) -> str:
    return f"{v:.3f}".rstrip("0").rstrip(".")


def build_recommended_env(profile: SystemProfile) -> Dict[str, str]:
    net = profile["network"]
    max_retrans = float(net["max_retrans_per_s"])
    max_drop = float(net["max_drop_per_s"])
    max_errdrop = float(net["max_errdrop_per_s"])
    max_errdrop_ratio = float(net["max_errdrop_ratio"])
    max_packets = float(net["max_packets_per_s"])
    net_retrans = max(120, int(max_retrans * 12 + 60))
    net_drop = max(80, int(max_drop * 15 + 80))
    net_errdrop = max(100, int(max_errdrop * 12 + 80))
    net_min_packets = max(20, int(max_packets * 0.05))
    net_errdrop_ratio = max(0.01, min(0.2, max_errdrop_ratio * 2.0 + 0.01))

    return {
        "OOM_POLL_INTERVAL_SECONDS": "0.5",
        "OOM_CPU_CHECK_INTERVAL_SECONDS": "0.5",
        "OOM_MEMORY_CHECK_INTERVAL_SECONDS": "0.5",
        "OOM_DISK_CHECK_INTERVAL_SECONDS": "0.5",
        "OOM_NETWORK_CHECK_INTERVAL_SECONDS": "0.5",
        "OOM_CPU_CORE_FULL_THRESHOLD": "99",
        "OOM_CPU_FULL_DURATION_SECONDS": "10",
        "OOM_RAM_FULL_THRESHOLD": "0.97",
        "OOM_RAM_FULL_DURATION_SECONDS": "6",
        "OOM_SWAP_FULL_THRESHOLD": "0.95",
        "OOM_DISK_FULL_THRESHOLD": "0.999",
        "OOM_DISK_FREE_LOW_GB": "0",
        "OOM_DISK_FULL_DURATION_SECONDS": "10",
        "OOM_DISK_PARTITION_REFRESH_SECONDS": "30",
        "OOM_NET_BLOCK_RETRANS_PER_SEC": str(net_retrans),
        "OOM_NET_BLOCK_DROP_PER_SEC": str(net_drop),
        "OOM_NET_BLOCK_ERRDROP_PER_SEC": str(net_errdrop),
        "OOM_NET_BLOCK_MIN_PACKETS_PER_SEC": str(net_min_packets),
        "OOM_NET_BLOCK_ERRDROP_RATIO": fmt_ratio(net_errdrop_ratio),
        "OOM_NET_BLOCK_RETRANS_RATIO": "0.05",
        "OOM_NET_BLOCK_DURATION_SECONDS": "5",
        "OOM_NET_USE_NETSTAT": "1",
        "OOM_NET_NETSTAT_INTERVAL_SECONDS": "10",
        "OOM_NET_EWMA_ALPHA": "0.2",
        "OOM_NET_DYNAMIC_MULTIPLIER": "4.0",
        "OOM_PRIORITY_SET_QOS_INTERACTIVE": "1",
        "OOM_PRIORITY_TARGET_NICE": "-10",
        "OOM_DECISION_TIMEOUT_SECONDS": "3",
        "OOM_TRIGGER_COOLDOWN_SECONDS": "120",
        "OOM_IGNORE_DURATION_SECONDS": "60",
    }


def print_profile(profile: SystemProfile) -> None:
    print("System profile:")
    print(
        f"- CPU: physical={profile['cpu_physical']} logical={profile['cpu_logical']} "
        f"load={profile['loadavg'][0]:.2f}/{profile['loadavg'][1]:.2f}/{profile['loadavg'][2]:.2f}"
    )
    print(
        f"- Memory: used={profile['memory_percent']:.1f}% "
        f"available={profile['memory_available_gb']:.2f}GB "
        f"swap={profile['swap_percent']:.1f}% ({profile['swap_used_gb']:.2f}/{profile['swap_total_gb']:.2f}GB)"
    )

    disks = profile["disks"]
    if disks:
        fullest = disks[0]
        print(
            f"- Disk(fullest): {fullest['mountpoint']} used={fullest['percent']:.1f}% "
            f"free={fullest['free_gb']:.2f}GB total={fullest['total_gb']:.2f}GB"
        )
    else:
        print("- Disk(fullest): N/A")

    net = profile["network"]
    print(
        f"- Network(sample {profile['sample_seconds']}s): "
        f"scope={net['scope']} "
        f"max_retrans={net['max_retrans_per_s']:.2f}/s "
        f"max_drop={net['max_drop_per_s']:.2f}/s "
        f"max_errdrop={net['max_errdrop_per_s']:.2f}/s "
        f"max_errdrop_ratio={net['max_errdrop_ratio']:.4f} "
        f"max_packets={net['max_packets_per_s']:.2f}/s "
        f"use_netstat={profile['net_use_netstat']}"
    )

    print("- Top CPU processes:")
    for pid, cpu, rss_mb, cmd in profile["top_cpu"]:
        print(f"  pid={pid} cpu={cpu:.1f}% rss={rss_mb:.1f}MB cmd={cmd}")

    print("- Top RSS processes:")
    for pid, cpu, rss_mb, cmd in profile["top_mem"]:
        print(f"  pid={pid} cpu={cpu:.1f}% rss={rss_mb:.1f}MB cmd={cmd}")


def print_recommended_env(profile: SystemProfile) -> None:
    env_map = build_recommended_env(profile)
    print("Recommended environment variables:")
    for key in sorted(env_map):
        print(f"{key}={env_map[key]}")


def choose_most_expensive_pid(
    self_pid: int,
    cmd_re: Optional[re.Pattern[str]] = None,
    strategy: str = "balanced",
) -> Optional[int]:
    best_pid = None
    best_score = -1.0
    vm_total_mb = 0.0
    try:
        vm_total_mb = float(psutil.virtual_memory().total) / 1024.0 / 1024.0
    except Exception:
        vm_total_mb = 0.0

    for pid, cpu, rss_mb, command in list_heavy_processes():
        if pid <= 1 or pid == self_pid:
            continue
        if cmd_re is not None and not cmd_re.search(command):
            continue
        base = os.path.basename(command)
        if base in CRITICAL_NAME_EXCLUDES:
            continue
        rss_ratio = (rss_mb / vm_total_mb) if vm_total_mb > 0 else 0.0

        if strategy == "memory":
            # Memory pressure path: aggressively favor large RSS holders.
            score = cpu * 0.4 + min(rss_mb / 96.0, 260.0) + rss_ratio * 500.0
        elif strategy == "cpu":
            # CPU saturation path: keep CPU as dominant signal.
            score = cpu * 2.6 + min(rss_mb / 512.0, 80.0) + rss_ratio * 40.0
        else:
            # Balanced default.
            score = cpu * 1.2 + min(rss_mb / 192.0, 150.0) + rss_ratio * 120.0

        if score > best_score:
            best_score = score
            best_pid = pid

    return best_pid


def choose_cleanup_strategy(reason: str) -> str:
    r = reason.lower()
    if "ram" in r or "swap" in r or "内存" in r or "磁盘" in r or "disk" in r:
        return "memory"
    if "cpu" in r:
        return "cpu"
    return "balanced"


def is_qq_or_wechat_process(name: str, cmdline: str) -> bool:
    name_lower = name.strip().lower()
    cmd_lower = cmdline.lower()

    if name_lower in QQ_PROCESS_NAMES or name_lower in WECHAT_PROCESS_NAMES:
        return True

    return (
        any(marker in cmd_lower for marker in QQ_CMD_MARKERS)
        or any(marker in cmd_lower for marker in WECHAT_CMD_MARKERS)
    )


def collect_qq_wechat_pids(self_pid: int) -> List[int]:
    hits: List[int] = []
    for proc in psutil.process_iter(attrs=["pid", "name", "cmdline"]):
        pid = proc.info.get("pid")
        if pid is None or pid <= 1 or pid == self_pid:
            continue

        name = proc.info.get("name") or ""
        cmdline = " ".join(proc.info.get("cmdline") or []).lower()
        if is_qq_or_wechat_process(name, cmdline):
            hits.append(pid)
    return sorted(set(hits))


def terminate_pid(pid: int) -> bool:
    try:
        proc = psutil.Process(pid)
    except psutil.Error:
        return False

    try:
        proc.terminate()
        proc.wait(timeout=1.5)
        logging.info("Terminated pid=%s (%s)", pid, proc.name())
        return True
    except psutil.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=1.5)
            logging.info("Killed pid=%s (%s)", pid, proc.name())
            return True
        except psutil.Error as exc:
            logging.warning("Failed to kill pid=%s: %s", pid, exc)
            return False
    except psutil.Error as exc:
        logging.warning("Failed to terminate pid=%s: %s", pid, exc)
        return False


class OOMGuard:
    def __init__(self, config: GuardConfig) -> None:
        self.cfg = config
        self.cpu_hot_seconds = 0.0
        self.mem_hot_seconds = 0.0
        self.disk_hot_seconds = 0.0
        self.net_hot_seconds = 0.0
        self.disk_watch_mounts: List[str] = []
        self.last_disk_watch_refresh_mono = 0.0
        self.last_psutil_net_counter: Optional[PsutilNetCounter] = None
        self.netstat_sampler: Optional[NetstatRateSampler] = None
        if self.cfg.net_use_netstat:
            self.netstat_sampler = NetstatRateSampler(self.cfg.net_netstat_interval_seconds)
            self.netstat_sampler.start()
        self.ewma_errdrop_rate = 0.0
        self.ewma_retrans_rate = 0.0
        self.ewma_drop_rate = 0.0
        self.ewma_errdrop_ratio = 0.0
        self.ewma_retrans_ratio = 0.0
        self.last_action_ts = 0.0
        self.ignore_until_ts = 0.0
        self.cleanup_cmd_re: Optional[re.Pattern[str]] = None
        if self.cfg.cleanup_target_regex:
            try:
                self.cleanup_cmd_re = re.compile(self.cfg.cleanup_target_regex, flags=re.IGNORECASE)
            except re.error as exc:
                logging.warning("Invalid OOM_CLEANUP_TARGET_REGEX=%r: %s", self.cfg.cleanup_target_regex, exc)

    def close(self) -> None:
        if self.netstat_sampler:
            self.netstat_sampler.stop(timeout=1.0)

    def _refresh_disk_watch_mounts(self, force: bool = False) -> None:
        now_mono = time.monotonic()
        if (
            not force
            and self.disk_watch_mounts
            and now_mono - self.last_disk_watch_refresh_mono < self.cfg.disk_partition_refresh_seconds
        ):
            return

        try:
            partitions = psutil.disk_partitions(all=False)
        except psutil.Error:
            return

        # Deduplicate APFS/system views that map to same backing store and size.
        picked: Dict[Tuple[str, int], Tuple[str, float]] = {}
        fallback_mounts: List[str] = []
        for part in partitions:
            if part.fstype in PSEUDO_FS_TYPES:
                continue
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except (PermissionError, OSError):
                continue
            fallback_mounts.append(part.mountpoint)
            device_key = part.device
            m = re.match(r"^(/dev/disk\\d+)", part.device)
            if m:
                device_key = m.group(1)
            dedup_key = (device_key, int(usage.total))
            current = picked.get(dedup_key)
            if current is None or usage.percent > current[1]:
                picked[dedup_key] = (part.mountpoint, usage.percent)

        mounts = [v[0] for v in picked.values()] if picked else fallback_mounts
        if mounts:
            self.disk_watch_mounts = sorted(set(mounts))
            self.last_disk_watch_refresh_mono = now_mono

    def check_cpu(self) -> Optional[str]:
        per_core = psutil.cpu_percent(interval=None, percpu=True)
        if not per_core:
            return None

        if all(v >= self.cfg.cpu_core_full_threshold for v in per_core):
            self.cpu_hot_seconds += self.cfg.cpu_check_interval_seconds
            if self.cpu_hot_seconds >= self.cfg.cpu_full_duration_seconds:
                self.cpu_hot_seconds = 0.0
                return f"CPU 全核心 >= {self.cfg.cpu_core_full_threshold:.0f}% 持续 {self.cfg.cpu_full_duration_seconds}s"
        else:
            self.cpu_hot_seconds = 0.0
        return None

    def check_memory(self) -> Optional[str]:
        vm = psutil.virtual_memory()
        sw = psutil.swap_memory()
        ram_hit = vm.percent / 100.0 >= self.cfg.ram_full_threshold
        swap_hit = sw.total > 0 and sw.percent / 100.0 >= self.cfg.swap_full_threshold
        if ram_hit or swap_hit:
            self.mem_hot_seconds += self.cfg.memory_check_interval_seconds
            if self.mem_hot_seconds >= self.cfg.ram_full_duration_seconds:
                self.mem_hot_seconds = 0.0
                if ram_hit:
                    return f"RAM 使用率 {vm.percent:.1f}% 持续 {self.cfg.ram_full_duration_seconds}s"
                return f"Swap 使用率 {sw.percent:.1f}% 持续 {self.cfg.ram_full_duration_seconds}s"
        else:
            self.mem_hot_seconds = 0.0
        return None

    def check_disk(self) -> Optional[str]:
        self._refresh_disk_watch_mounts(force=False)
        mounts = self.disk_watch_mounts
        if not mounts:
            return None

        hot_msg = None
        for mountpoint in mounts:
            try:
                usage = psutil.disk_usage(mountpoint)
            except (PermissionError, OSError):
                continue
            ratio = usage.percent / 100.0
            free_gb = usage.free / 1024.0 / 1024.0 / 1024.0
            free_gate_ok = self.cfg.disk_free_low_gb <= 0.0 or free_gb <= self.cfg.disk_free_low_gb
            if ratio >= self.cfg.disk_full_threshold and free_gate_ok:
                hot_msg = (
                    f"磁盘 {mountpoint} 使用率 {usage.percent:.1f}%, "
                    f"可用空间 {free_gb:.2f}GB"
                )
                break

        if hot_msg:
            self.disk_hot_seconds += self.cfg.disk_check_interval_seconds
            if self.disk_hot_seconds >= self.cfg.disk_full_duration_seconds:
                self.disk_hot_seconds = 0.0
                return f"{hot_msg} 持续 {self.cfg.disk_full_duration_seconds}s"
        else:
            self.disk_hot_seconds = 0.0
        return None

    def check_network(self) -> Optional[str]:
        current_ps = read_psutil_network_counter()
        if not current_ps:
            return None

        if self.last_psutil_net_counter is None:
            self.last_psutil_net_counter = current_ps
            return None

        elapsed = max(current_ps.ts - self.last_psutil_net_counter.ts, 1e-6)
        errdrop_rate = max(0.0, (current_ps.errdrop - self.last_psutil_net_counter.errdrop) / elapsed)
        packet_rate = max(0.0, (current_ps.packets - self.last_psutil_net_counter.packets) / elapsed)
        errdrop_ratio = errdrop_rate / max(packet_rate, 1.0)
        self.last_psutil_net_counter = current_ps

        alpha = min(1.0, max(0.01, self.cfg.net_ewma_alpha))
        self.ewma_errdrop_rate = (1 - alpha) * self.ewma_errdrop_rate + alpha * errdrop_rate
        self.ewma_errdrop_ratio = (1 - alpha) * self.ewma_errdrop_ratio + alpha * errdrop_ratio

        retrans_rate = 0.0
        drop_rate = 0.0
        netstat_age = float("inf")
        if self.netstat_sampler:
            retrans_rate, drop_rate, netstat_age = self.netstat_sampler.get_rates()
        retrans_ratio = retrans_rate / max(packet_rate, 1.0)

        self.ewma_retrans_rate = (1 - alpha) * self.ewma_retrans_rate + alpha * retrans_rate
        self.ewma_drop_rate = (1 - alpha) * self.ewma_drop_rate + alpha * drop_rate
        self.ewma_retrans_ratio = (1 - alpha) * self.ewma_retrans_ratio + alpha * retrans_ratio

        dyn_mult = max(1.5, self.cfg.net_dynamic_multiplier)
        dynamic_errdrop_thresh = max(self.cfg.net_block_errdrop_per_sec, self.ewma_errdrop_rate * dyn_mult)
        dynamic_errdrop_ratio = max(self.cfg.net_block_errdrop_ratio, self.ewma_errdrop_ratio * dyn_mult)
        dynamic_retrans_thresh = max(self.cfg.net_block_retrans_per_sec, self.ewma_retrans_rate * dyn_mult)
        dynamic_drop_thresh = max(self.cfg.net_block_drop_per_sec, self.ewma_drop_rate * dyn_mult)
        dynamic_retrans_ratio = max(self.cfg.net_block_retrans_ratio, self.ewma_retrans_ratio * dyn_mult)

        psutil_hot = (
            packet_rate >= self.cfg.net_block_min_packets_per_sec
            and (errdrop_rate >= dynamic_errdrop_thresh or errdrop_ratio >= dynamic_errdrop_ratio)
        )
        netstat_hot = (
            self.cfg.net_use_netstat
            and netstat_age <= max(self.cfg.net_netstat_interval_seconds * 2.0, 20.0)
            and packet_rate >= self.cfg.net_block_min_packets_per_sec
            and (
                retrans_rate >= dynamic_retrans_thresh
                or drop_rate >= dynamic_drop_thresh
                or retrans_ratio >= dynamic_retrans_ratio
            )
        )

        if netstat_hot or psutil_hot:
            self.net_hot_seconds += self.cfg.network_check_interval_seconds
            if self.net_hot_seconds >= self.cfg.net_block_duration_seconds:
                self.net_hot_seconds = 0.0
                return (
                    "网络栈阻塞迹象："
                    f"重传速率 {retrans_rate:.1f}/s, 丢包速率 {drop_rate:.1f}/s, "
                    f"错误丢弃速率 {errdrop_rate:.1f}/s, 错误占比 {errdrop_ratio:.4f}, "
                    f"包速率 {packet_rate:.1f}/s, 统计范围 {current_ps.scope}"
                )
        else:
            self.net_hot_seconds = 0.0
        return None

    def should_skip_action(self, now: float) -> bool:
        if now < self.ignore_until_ts:
            return True
        if now - self.last_action_ts < self.cfg.trigger_cooldown_seconds:
            return True
        return False

    def perform_cleanup(self, reason: str) -> None:
        self_pid = os.getpid()
        target_pids: List[int] = []
        strategy = choose_cleanup_strategy(reason)

        top_pid = choose_most_expensive_pid(
            self_pid,
            cmd_re=self.cleanup_cmd_re,
            strategy=strategy,
        )
        if top_pid:
            target_pids.append(top_pid)

        if self.cfg.cleanup_kill_qq_wechat:
            target_pids.extend(collect_qq_wechat_pids(self_pid))
        target_pids = sorted(set(target_pids))

        if not target_pids:
            logging.warning("Cleanup triggered by [%s], but no target process found", reason)
            return

        logging.warning(
            "Cleanup triggered by [%s], strategy=%s, killing pids=%s",
            reason,
            strategy,
            target_pids,
        )
        for pid in target_pids:
            terminate_pid(pid)

    def handle_trigger(self, reason: str) -> None:
        now = time.time()
        if self.should_skip_action(now):
            return

        reason_text = human_reason(
            reason,
            "3 秒内未响应将自动清理（杀最重进程 + QQ + 微信）。",
        )
        action = ask_user_action(reason_text, self.cfg.decision_timeout_seconds)
        logging.warning("Trigger reason=%s, user_action=%s", reason, action)

        if action == "IGNORE":
            self.ignore_until_ts = now + self.cfg.ignore_duration_seconds
            self.last_action_ts = now
            return

        # TIMEOUT and CLEAN both perform cleanup.
        self.perform_cleanup(reason)
        self.last_action_ts = now

    def run(self) -> None:
        # Prime cpu_percent baseline.
        psutil.cpu_percent(interval=None, percpu=True)
        last_cpu_check = 0.0
        last_mem_check = 0.0
        last_disk_check = 0.0
        last_net_check = 0.0

        while True:
            now = time.monotonic()
            reason: Optional[str] = None

            if now - last_cpu_check >= self.cfg.cpu_check_interval_seconds:
                last_cpu_check = now
                reason = self.check_cpu()

            if reason is None and now - last_mem_check >= self.cfg.memory_check_interval_seconds:
                last_mem_check = now
                reason = self.check_memory()

            if reason is None and now - last_disk_check >= self.cfg.disk_check_interval_seconds:
                last_disk_check = now
                reason = self.check_disk()

            if reason is None and now - last_net_check >= self.cfg.network_check_interval_seconds:
                last_net_check = now
                reason = self.check_network()

            if reason:
                self.handle_trigger(reason)

            next_due = min(
                last_cpu_check + self.cfg.cpu_check_interval_seconds,
                last_mem_check + self.cfg.memory_check_interval_seconds,
                last_disk_check + self.cfg.disk_check_interval_seconds,
                last_net_check + self.cfg.network_check_interval_seconds,
            )
            sleep_for = max(0.2, min(self.cfg.poll_interval_seconds, next_due - time.monotonic()))
            time.sleep(sleep_for)


def main() -> int:
    parser = argparse.ArgumentParser(description="macOS OOM/performance watchdog")
    parser.add_argument("--analyze", action="store_true", help="Analyze current system state and print recommendations")
    parser.add_argument(
        "--print-recommended-env",
        action="store_true",
        help="Print only KEY=VALUE recommended env lines (for scripts)",
    )
    parser.add_argument(
        "--seconds",
        type=int,
        default=8,
        help="Sampling seconds for analyze mode (default: 8)",
    )
    parser.add_argument(
        "--analyze-netstat",
        action="store_true",
        help="In analyze mode, include netstat sampling (higher overhead)",
    )
    args = parser.parse_args()

    if sys.platform != "darwin":
        print("This service is designed for macOS only.", file=sys.stderr)
        return 2

    if args.analyze or args.print_recommended_env:
        profile = gather_system_profile(
            sample_seconds=max(1, args.seconds),
            use_netstat=args.analyze_netstat,
        )
        if args.analyze:
            print_profile(profile)
            print()
            print_recommended_env(profile)
            return 0
        env_map = build_recommended_env(profile)
        for key in sorted(env_map):
            print(f"{key}={env_map[key]}")
        return 0

    setup_logging()
    cfg = load_config()
    logging.info("Config loaded: %s", cfg)
    if cfg.priority_set_qos_interactive:
        elevate_thread_qos_interactive()
    elevate_process_priority(cfg.priority_target_nice)

    guard = OOMGuard(cfg)

    def _signal_handler(signum: int, _frame: object) -> None:
        logging.info("Received signal %s, exiting", signum)
        raise SystemExit(0)

    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    try:
        guard.run()
    finally:
        guard.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
