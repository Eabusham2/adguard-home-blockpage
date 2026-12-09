"""Conservative, read-only memory preflight for a local AdGuard Home update.

Deploy with host networking, the host cgroup namespace, and read-only mounts of
/proc at /host-proc and /sys/fs/cgroup at /host-cgroup.  No Docker socket, process
restart, signal, memory-control write, DNS lookup, or outgoing connection is used.

This is a heuristic, NOT an OOM guarantee or a memory reservation.  AdGuard can
allocate more than its present footprint while rebuilding filters; unrelated
processes can also allocate after the check.  The caller must serialize updates,
check API readiness separately, and avoid automatically retrying mutations.

The guard requires room for another current AdGuard memory footprint plus
64 MiB, with 64 MiB of host reserve and 32 MiB below each finite cgroup boundary.
Like Bonsai, available capacity includes free active disk swap and half of free
active zram swap, subject to AdGuard's ancestor limits.  At least 64 MiB of real
RAM must be available at check time.  The weighted credit is a heuristic, not a
prediction of future compression or reserved swap.  Existing compression savings
are not added again.
The v2 memory.high throttle remains a conservative boundary, not a hard limit.
Unavailable required counters and rapid growth between two samples are rejected.
"""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path, PurePosixPath
import re
import socket
import time
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit


MIB = 1024 * 1024
MAX_PROC_ENTRIES = 65536
MAX_PROCESSES = 32768
UNLIMITED_V1 = 1 << 60
REBUILD_PADDING = 64 * MIB
HOST_RESERVE = 64 * MIB
CGROUP_RESERVE = 32 * MIB
ZRAM_CREDIT_DIVISOR = 2  # Bonsai's 50% credit; keep byte arithmetic integral.


class MemoryGuardError(RuntimeError):
    """The guard could not establish sufficient memory headroom."""


@dataclass(frozen=True)
class _Boundary:
    key: str
    usage: int
    limit: int
    combined: bool = False


@dataclass(frozen=True)
class _Snapshot:
    pid: int
    start_ticks: int
    rss: int
    process_swap: int
    cg_usage: int
    host_available: int
    disk_swap_free: int
    zram_swap_free: int
    swap_allowance: int | None
    identity: tuple[str, str, str]
    boundaries: tuple[_Boundary, ...]
    swap_limits: tuple[tuple[str, int | None], ...]
    swap_areas: tuple[tuple[str, str, int], ...]


def _text(path: Path, limit: int = 65536) -> str:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise MemoryGuardError("A memory-status file exceeded its safe size limit.")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise MemoryGuardError("A memory-status file could not be understood.") from None


def _number(text: str) -> int:
    value = text.strip()
    if not re.fullmatch(r"[0-9]{1,20}", value):
        raise MemoryGuardError("The host returned an invalid memory measurement.")
    number = int(value)
    if number >= 1 << 64:
        raise MemoryGuardError("The host returned an invalid memory measurement.")
    return number


def _bytes_field(text: str, field: str) -> int:
    matches = re.findall(rf"^{re.escape(field)}:\s+([0-9]+)\s+kB\s*$", text, re.M)
    if len(matches) != 1:
        raise MemoryGuardError("Required host memory information is unavailable.")
    return _number(matches[0]) * 1024


def _verify_local_api(agh_url: str) -> None:
    """Check locality using a local UDP bind; never resolve or connect."""
    try:
        parsed = urlsplit(agh_url)
        hostname = parsed.hostname
        port = parsed.port
        if (
            parsed.scheme not in ("http", "https")
            or not hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or (port is not None and not 1 <= port <= 65535)
        ):
            raise ValueError
        if hostname == "localhost":
            address = ipaddress.ip_address("127.0.0.1")
        else:
            # A hostname or zone-id would require an additional resolution path.
            if "%" in hostname:
                raise ValueError
            address = ipaddress.ip_address(hostname)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        if address.is_unspecified or address.is_multicast:
            raise ValueError
    except (ValueError, TypeError):
        raise MemoryGuardError(
            "Memory protection requires AGH_URL to use this host's literal IP "
            "address or localhost, without credentials in the URL."
        ) from None
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.bind((str(address), 0))
    except OSError:
        raise MemoryGuardError(
            "The AdGuard API address is not available on this host; "
            "its memory cannot be checked safely."
        ) from None


def _process(proc_root: Path) -> tuple[int, int, int, int, str]:
    candidates: list[int] = []
    count = 0
    entries = 0
    with os.scandir(proc_root) as directory:
        for entry in directory:
            entries += 1
            if entries > MAX_PROC_ENTRIES:
                raise MemoryGuardError("The host process list exceeded its safe scan limit.")
            if not entry.name.isascii() or not entry.name.isdecimal():
                continue
            count += 1
            if count > MAX_PROCESSES:
                raise MemoryGuardError("The host process list exceeded its safe scan limit.")
            try:
                name = _text(proc_root / entry.name / "comm", 256).strip()
            except (FileNotFoundError, ProcessLookupError):
                continue  # An unrelated process may exit during the scan.
            if name == "AdGuardHome":
                candidates.append(int(entry.name))
                if len(candidates) > 1:
                    raise MemoryGuardError(
                        "More than one AdGuard Home process is running; "
                        "memory protection cannot identify the correct instance."
                    )
    if len(candidates) != 1:
        raise MemoryGuardError(
            "The running AdGuard Home process could not be identified. "
            "Check the read-only host status mounts."
        )
    pid = candidates[0]
    base = proc_root / str(pid)
    status = _text(base / "status")
    rss = _bytes_field(status, "VmRSS")
    process_swap = _bytes_field(status, "VmSwap")
    if rss <= 0:
        raise MemoryGuardError("AdGuard Home has no usable resident-memory measurement.")
    stat = _text(base / "stat", 16384)
    # The parenthesized comm field can contain spaces and ')' characters.
    suffix = stat.rsplit(")", 1)
    if len(suffix) != 2:
        raise MemoryGuardError("AdGuard Home's process identity could not be checked.")
    fields = suffix[1].split()
    if len(fields) < 20:
        raise MemoryGuardError("AdGuard Home's process identity could not be checked.")
    start_ticks = _number(fields[19])  # Field 22; suffix begins at field 3.
    return pid, start_ticks, rss, process_swap, _text(base / "cgroup", 32768)


def _absolute_path(value: str) -> PurePosixPath:
    if (
        not value.startswith("/")
        or len(value) > 4096
        or "\x00" in value
        or "\n" in value
        or any(part in (".", "..") for part in value.split("/"))
    ):
        raise MemoryGuardError("The host reported an unsupported cgroup path.")
    return PurePosixPath(value)


def _unescape_mount(value: str) -> str:
    result = re.sub(
        r"\\(040|011|012|134)",
        lambda match: chr(int(match.group(1), 8)),
        value,
    )
    # A path containing a newline or NUL cannot be parsed safely here.
    if "\n" in result or "\x00" in result:
        raise MemoryGuardError("The host reported an unsupported cgroup mount.")
    return result


def _membership(text: str) -> tuple[str, PurePosixPath]:
    v1: list[PurePosixPath] = []
    v2: list[PurePosixPath] = []
    for line in text.splitlines():
        fields = line.split(":", 2)
        if len(fields) != 3:
            raise MemoryGuardError("AdGuard Home's cgroup membership is invalid.")
        identifier, controllers, path = fields
        if "memory" in controllers.split(","):
            v1.append(_absolute_path(path))
        elif identifier == "0" and controllers == "":
            v2.append(_absolute_path(path))
    # In a hybrid hierarchy, v1 owns memory if it explicitly lists it.
    if len(v1) == 1:
        return "v1", v1[0]
    if len(v1) > 1 or len(v2) != 1:
        raise MemoryGuardError("AdGuard Home's memory hierarchy is unavailable or ambiguous.")
    return "v2", v2[0]


def _mount(proc_root: Path, cg_root: Path, version: str) -> Path:
    candidates: set[PurePosixPath] = set()
    expected_prefix = PurePosixPath("/sys/fs/cgroup")
    for line in _text(proc_root / "1" / "mountinfo", 512 * 1024).splitlines():
        halves = line.split(" - ", 1)
        if len(halves) != 2:
            continue
        left, right = halves[0].split(), halves[1].split()
        if len(left) < 6 or len(right) < 3:
            continue
        fstype = right[0]
        is_match = fstype == "cgroup2" if version == "v2" else (
            fstype == "cgroup" and "memory" in right[2].split(",")
        )
        if not is_match:
            continue
        mountpoint = _absolute_path(_unescape_mount(left[4]))
        try:
            relative = mountpoint.relative_to(expected_prefix)
        except ValueError:
            continue
        if _absolute_path(_unescape_mount(left[3])) != PurePosixPath("/"):
            # A delegated subtree hides limits imposed by higher ancestors.
            continue
        candidates.add(relative)
    if len(candidates) != 1:
        raise MemoryGuardError(
            "The complete host memory hierarchy could not be inspected. "
            "Check the read-only cgroup mount and host cgroup namespace."
        )
    return cg_root.joinpath(*next(iter(candidates)).parts)


def _limit(path: Path, version: str) -> int | None:
    raw = _text(path, 128).strip()
    if version == "v2" and raw == "max":
        return None
    value = _number(raw)
    if version == "v1" and value >= UNLIMITED_V1:
        return None
    return value


def _cgroup(
    proc_root: Path, cg_root: Path, membership: str,
) -> tuple[
    int, tuple[str, str, str], tuple[_Boundary, ...], int | None,
    tuple[tuple[str, int | None], ...],
]:
    version, relative = _membership(membership)
    mount = _mount(proc_root, cg_root, version)
    leaf = mount.joinpath(*relative.parts[1:])
    # Resolve symlinks while ensuring no configured mount/path escapes its root.
    try:
        mount_real = mount.resolve(strict=True)
        root_real = cg_root.resolve(strict=True)
        mount_real.relative_to(root_real)
        leaf_real = leaf.resolve(strict=True)
        leaf_real.relative_to(mount_real)
    except (OSError, ValueError):
        raise MemoryGuardError("The host memory hierarchy is incomplete or inaccessible.") from None

    boundaries: list[_Boundary] = []
    swap_limits: list[tuple[str, int | None]] = []
    swap_available: int | None = None
    leaf_usage = 0
    current = leaf_real
    while True:
        at_root = current == mount_real
        key = current.relative_to(mount_real).as_posix()
        if version == "v2":
            usage_path = current / "memory.current"
            if at_root and not usage_path.exists():
                # The true v2 root has no memory.current/max/high interface.
                controllers = _text(current / "cgroup.controllers", 4096).split()
                if "memory" not in controllers:
                    raise MemoryGuardError("The host memory controller is unavailable.")
                usage = 0
            else:
                usage = _number(_text(usage_path, 128))
                for filename in ("memory.max", "memory.high"):
                    path = current / filename
                    if at_root and not path.exists():
                        continue
                    value = _limit(path, version)
                    if value is not None:
                        boundaries.append(_Boundary(key + ":" + filename, usage, value))
                swap_limit = current / "memory.swap.max"
                swap_usage = current / "memory.swap.current"
                if swap_limit.exists() != swap_usage.exists():
                    raise MemoryGuardError("The host memory-and-swap information is incomplete.")
                if swap_limit.exists():
                    value = _limit(swap_limit, version)
                    used = _number(_text(swap_usage, 128))
                    swap_limits.append((key + ":swap", value))
                    if value is not None:
                        room = max(0, value - used)
                        swap_available = room if swap_available is None else min(swap_available, room)
                else:
                    # Older kernels may not expose swap accounting.  RAM-only
                    # operation remains possible; unverified swap gets no credit.
                    swap_limits.append((key + ":swap", -1))
                    swap_available = 0
        else:
            usage = _number(_text(current / "memory.usage_in_bytes", 128))
            memory_limit = _limit(current / "memory.limit_in_bytes", version)
            if memory_limit is not None:
                boundaries.append(_Boundary(key + ":memory", usage, memory_limit))
            swappiness_path = current / "memory.swappiness"
            if swappiness_path.exists():
                swappiness = _number(_text(swappiness_path, 128))
                if swappiness > 200:
                    raise MemoryGuardError("The host memory swappiness setting is invalid.")
                swap_limits.append((key + ":swappiness", swappiness))
                # v1 limit reclaim strictly forbids swapping at swappiness 0,
                # even when the combined memory-and-swap limit permits it.
                if swappiness == 0:
                    swap_available = 0
            else:
                swap_limits.append((key + ":swappiness", -1))
                swap_available = 0  # Unverified swap policy: retain RAM-only operation.
            swap_limit = current / "memory.memsw.limit_in_bytes"
            swap_usage = current / "memory.memsw.usage_in_bytes"
            if swap_limit.exists() != swap_usage.exists():
                raise MemoryGuardError("The host memory-and-swap information is incomplete.")
            if swap_limit.exists():
                value = _limit(swap_limit, version)
                used = _number(_text(swap_usage, 128))
                swap_limits.append((key + ":memory+swap", value))
                if value is not None:
                    if memory_limit is None or value < memory_limit:
                        raise MemoryGuardError("The host memory-and-swap limits are inconsistent.")
                    # v1 memsw is a combined cap, not a second pool.  Credit
                    # at most the configured swap portion left after its usage.
                    room = max(0, value - memory_limit - max(0, used - usage))
                    swap_available = room if swap_available is None else min(swap_available, room)
                    boundaries.append(_Boundary(key + ":memory+swap", used, value, True))
            else:
                swap_limits.append((key + ":memory+swap", -1))
                swap_available = 0
        if current == leaf_real:
            leaf_usage = usage
        if at_root:
            break
        current = current.parent
    return (leaf_usage, (version, str(relative), str(mount_real)), tuple(boundaries),
            swap_available, tuple(swap_limits))


def _cap_swap(disk: int, zram: int, allowance: int) -> tuple[int, int]:
    """Apply a logical-byte limit before weighting, using the lower credit first."""
    zram = min(zram, allowance)
    return min(disk, allowance - zram), zram


def _swap_free(
    proc_root: Path, meminfo: str,
) -> tuple[int, int, tuple[tuple[str, str, int], ...]]:
    total = _bytes_field(meminfo, "SwapTotal")
    free = _bytes_field(meminfo, "SwapFree")
    if free > total:
        raise MemoryGuardError("Host free swap could not be checked reliably.")
    lines = _text(proc_root / "swaps").splitlines()
    if not lines or lines[0].split() != ["Filename", "Type", "Size", "Used", "Priority"]:
        raise MemoryGuardError("The active host swap information is unavailable.")
    disk = zram = 0
    areas: dict[str, tuple[str, str, int]] = {}
    for line in lines[1:]:
        fields = line.split()
        if (len(fields) != 5 or not fields[0].startswith("/")
                or fields[1] not in ("file", "partition")
                or not re.fullmatch(r"-?[0-9]{1,10}", fields[4])):
            raise MemoryGuardError("The active host swap information is invalid.")
        name, kind = fields[:2]
        size, used = _number(fields[2]) * 1024, _number(fields[3]) * 1024
        if size <= 0 or used > size or name in areas:
            raise MemoryGuardError("The active host swap information is inconsistent.")
        areas[name] = (name, kind, size)
        if kind == "partition" and re.fullmatch(r"zram[0-9]+", PurePosixPath(name).name):
            zram += size - used
        else:
            disk += size - used
    # meminfo and swaps are not an atomic snapshot.  Keep the smaller free
    # amount, assigning any discrepancy to cheaper zram credit first.  Neither
    # SwapFree nor existing zram/zswap savings is added as another pool.
    disk, zram = _cap_swap(disk, zram, free)
    return disk, zram, tuple(sorted(areas.values()))


def _sample(proc_root: Path, cg_root: Path) -> _Snapshot:
    pid, ticks, rss, process_swap, membership = _process(proc_root)
    meminfo = _text(proc_root / "meminfo")
    available = _bytes_field(meminfo, "MemAvailable")
    total = _bytes_field(meminfo, "MemTotal")
    if total <= 0 or not 0 <= available <= total:
        raise MemoryGuardError("Host available memory could not be checked reliably.")
    disk, zram, areas = _swap_free(proc_root, meminfo)
    usage, identity, boundaries, swap_available, swap_limits = _cgroup(
        proc_root, cg_root, membership,
    )
    return _Snapshot(pid, ticks, rss, process_swap, usage, available, disk, zram,
                     swap_available, identity, boundaries, swap_limits, areas)


def check_memory_headroom(
    agh_url: str,
    *,
    _proc_root: str | os.PathLike[str] = "/host-proc",
    _cgroup_root: str | os.PathLike[str] = "/host-cgroup",
    _sleep: Callable[[float], None] = time.sleep,
) -> dict:
    """Return non-secret metrics, or raise before any whitelist mutation.

    Private keyword arguments are provided for deterministic filesystem fixtures.
    Insufficient permissions, missing counters, inconsistent hierarchies and a
    changing AdGuard process all fail closed.  Error messages contain no URLs,
    credentials, command lines, environment values, or filesystem contents.
    """
    _verify_local_api(agh_url)
    try:
        proc_root, cg_root = Path(_proc_root), Path(_cgroup_root)
        first = _sample(proc_root, cg_root)
        _sleep(1.0)
        second = _sample(proc_root, cg_root)
    except MemoryGuardError:
        raise
    except (OSError, ValueError, IndexError):
        raise MemoryGuardError(
            "AdGuard Home's memory information is unavailable or changed during "
            "the check. No whitelist update was started."
        ) from None

    if (first.pid, first.start_ticks, first.identity) != (
        second.pid, second.start_ticks, second.identity
    ):
        raise MemoryGuardError("AdGuard Home is restarting or changing; try again after it settles.")
    for before, after in (
        (first.rss + first.process_swap, second.rss + second.process_swap),
        (first.cg_usage, second.cg_usage),
    ):
        if after - before > max(32 * MIB, before // 20):
            raise MemoryGuardError("AdGuard Home's memory use is still growing; try again after it settles.")
    first_limits = {entry.key: entry.limit for entry in first.boundaries}
    second_limits = {entry.key: entry.limit for entry in second.boundaries}
    if first_limits != second_limits or first.swap_limits != second.swap_limits:
        raise MemoryGuardError("AdGuard Home's memory limits changed during the check; try again later.")
    if first.swap_areas != second.swap_areas:
        raise MemoryGuardError("The host's active swap changed during the check; try again later.")

    footprint = max(first.rss + first.process_swap, second.rss + second.process_swap,
                    first.cg_usage, second.cg_usage)
    extra_required = footprint + REBUILD_PADDING
    available = min(first.host_available, second.host_available)
    disk_free = min(first.disk_swap_free, second.disk_swap_free)
    zram_free = min(first.zram_swap_free, second.zram_swap_free)
    allowance = min([disk_free + zram_free] + [value for value in (
        first.swap_allowance, second.swap_allowance,
    ) if value is not None])
    usable_disk, usable_zram = _cap_swap(disk_free, zram_free, allowance)
    swap_credit = usable_disk + usable_zram // ZRAM_CREDIT_DIVISOR
    effective_available = available + swap_credit
    if available < HOST_RESERVE:
        raise MemoryGuardError(
            f"Only {available / MIB:.1f} MiB of real RAM is available; "
            f"at least {HOST_RESERVE / MIB:.0f} MiB is required even with swap. "
            "No whitelist update was started."
        )
    if effective_available < extra_required + HOST_RESERVE:
        raise MemoryGuardError(
            f"Verified RAM plus usable swap is {effective_available / MIB:.1f} MiB "
            f"({available / MIB:.1f} MiB RAM, {swap_credit / MIB:.1f} MiB swap credit); "
            f"{(extra_required + HOST_RESERVE) / MIB:.1f} MiB is required including reserve. "
            "No whitelist update was started."
        )
    headrooms = [
        entry.limit - entry.usage + (0 if entry.combined else swap_credit)
        for entry in first.boundaries + second.boundaries
    ]
    cgroup_available = min(headrooms) if headrooms else None
    if cgroup_available is not None and cgroup_available < extra_required + CGROUP_RESERVE:
        raise MemoryGuardError(
            f"Only {max(0, cgroup_available) / MIB:.1f} MiB remains within AdGuard's "
            f"container or parent memory/swap boundaries; "
            f"{(extra_required + CGROUP_RESERVE) / MIB:.1f} MiB is required including reserve. "
            "No whitelist update was started."
        )
    return {
        "ok": True,
        "pid": second.pid,
        "cgroup_version": second.identity[0],
        "rss_mib": round(max(first.rss, second.rss) / MIB, 1),
        "process_swap_mib": round(max(first.process_swap, second.process_swap) / MIB, 1),
        "cgroup_usage_mib": round(max(first.cg_usage, second.cg_usage) / MIB, 1),
        "host_available_mib": round(available / MIB, 1),
        "disk_swap_free_mib": round(disk_free / MIB, 1),
        "zram_swap_free_mib": round(zram_free / MIB, 1),
        "swap_credit_mib": round(swap_credit / MIB, 1),
        "zram_credit_factor": 1 / ZRAM_CREDIT_DIVISOR,
        "effective_available_mib": round(effective_available / MIB, 1),
        "extra_required_mib": round(extra_required / MIB, 1),
        "cgroup_headroom_mib": None if cgroup_available is None else round(cgroup_available / MIB, 1),
        "host_reserve_mib": HOST_RESERVE // MIB,
        "cgroup_reserve_mib": CGROUP_RESERVE // MIB,
        "samples": 2,
    }
