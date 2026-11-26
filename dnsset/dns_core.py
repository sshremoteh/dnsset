"""Core DNS management, pure-stdlib UDP DNS client, hosts editor, and Termux/Linux support."""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional

SYSTEM_RESOLV = Path("/etc/resolv.conf")
TERMUX_RESOLV = Path("/data/data/com.termux/files/usr/etc/resolv.conf")
HOSTS_FILE = Path("/etc/hosts")
NSSWITCH_FILE = Path("/etc/nsswitch.conf")

DEFAULT_PROFILES: list[dict] = [
    {
        "id": "cloudflare",
        "name": "Cloudflare",
        "servers": ["1.1.1.1", "1.0.0.1"],
        "ipv6": ["2606:4700:4700::1111", "2606:4700:4700::1001"],
        "category": "Быстрый / Приватный",
        "description": "Быстрый публичный DNS без логирования.",
        "builtin": True,
    },
    {
        "id": "cloudflare-sec",
        "name": "Cloudflare Malware Block",
        "servers": ["1.1.1.2", "1.0.0.2"],
        "ipv6": ["2606:4700:4700::1112", "2606:4700:4700::1002"],
        "category": "Безопасность",
        "description": "Cloudflare DNS с блокировкой вредоносных сайтов и фишинга.",
        "builtin": True,
    },
    {
        "id": "google",
        "name": "Google Public DNS",
        "servers": ["8.8.8.8", "8.8.4.4"],
        "ipv6": ["2001:4860:4860::8888", "2001:4860:4860::8844"],
        "category": "Надёжный",
        "description": "Глобальный DNS от Google с поддержкой DNSSEC.",
        "builtin": True,
    },
    {
        "id": "quad9",
        "name": "Quad9",
        "servers": ["9.9.9.9", "149.112.112.112"],
        "ipv6": ["2620:fe::fe", "2620:fe::9"],
        "category": "Безопасность / Приватность",
        "description": "Швейцарский некоммерческий DNS с защитой от угроз.",
        "builtin": True,
    },
    {
        "id": "adguard",
        "name": "AdGuard DNS",
        "servers": ["94.140.14.14", "94.140.15.15"],
        "ipv6": ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
        "category": "Блокировка рекламы",
        "description": "Блокирует рекламу, трекеры и вредоносные домены.",
        "builtin": True,
    },
    {
        "id": "adguard-family",
        "name": "AdGuard Family",
        "servers": ["94.140.14.15", "94.140.15.16"],
        "ipv6": ["2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"],
        "category": "Семейный / AdBlock",
        "description": "Блокирует рекламу, трекеры и взрослый контент.",
        "builtin": True,
    },
    {
        "id": "mullvad",
        "name": "Mullvad DNS",
        "servers": ["194.242.2.2"],
        "ipv6": ["2a07:e340::2"],
        "category": "Приватность",
        "description": "DNS от Mullvad VPN без логов и с DNSSEC.",
        "builtin": True,
    },
    {
        "id": "mullvad-adblock",
        "name": "Mullvad AdBlock",
        "servers": ["194.242.2.3"],
        "ipv6": ["2a07:e340::3"],
        "category": "Приватность / AdBlock",
        "description": "Mullvad DNS с блокировкой рекламы и трекеров.",
        "builtin": True,
    },
    {
        "id": "opendns",
        "name": "Cisco OpenDNS",
        "servers": ["208.67.222.222", "208.67.220.220"],
        "ipv6": ["2620:119:35::35", "2620:119:53::53"],
        "category": "Надёжный",
        "description": "Стабильный DNS с защитой от фишинга.",
        "builtin": True,
    },
    {
        "id": "yandex",
        "name": "Yandex DNS",
        "servers": ["77.88.8.8", "77.88.8.1"],
        "ipv6": ["2a02:6b8::feed:0ff", "2a02:6b8:0:1::feed:0ff"],
        "category": "Региональный",
        "description": "Быстрый DNS с низким пингом для РФ и СНГ.",
        "builtin": True,
    },
]

QTYPE_MAP = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
}
QTYPE_REV = {v: k for k, v in QTYPE_MAP.items()}


@dataclass
class DNSProfile:
    id: str
    name: str
    servers: list[str]
    ipv6: list[str] = field(default_factory=list)
    category: str = "Свой DNS"
    description: str = ""
    builtin: bool = False
    latency_ms: Optional[float] = None
    bench_status: str = ""


@dataclass
class ResolvConfig:
    nameservers: list[str] = field(default_factory=list)
    search: list[str] = field(default_factory=list)
    domain: str = ""
    options: list[str] = field(default_factory=list)
    raw_lines: list[str] = field(default_factory=list)


@dataclass
class HostEntry:
    ip: str
    hostnames: list[str]
    comment: str = ""
    enabled: bool = True
    line_no: int = 0
    raw: str = ""


@dataclass
class LookupResult:
    domain: str
    qtype: str
    server: str
    latency_ms: Optional[float]
    answers: list[str]
    rcode: str
    error: str = ""


def detect_default_resolv() -> Path:
    """Pick the best writable resolv.conf for the current environment (Linux or Termux)."""
    prefix = os.environ.get("PREFIX", "")
    if prefix:
        termux_p = Path(prefix) / "etc" / "resolv.conf"
        if termux_p.exists() and not SYSTEM_RESOLV.exists():
            return termux_p
    if SYSTEM_RESOLV.exists() and os.access(SYSTEM_RESOLV.parent, os.W_OK):
        return SYSTEM_RESOLV
    if TERMUX_RESOLV.exists() and os.access(TERMUX_RESOLV.parent, os.W_OK):
        return TERMUX_RESOLV
    return SYSTEM_RESOLV


def get_available_targets() -> list[tuple[str, Path]]:
    targets: list[tuple[str, Path]] = []
    if SYSTEM_RESOLV.exists() or os.access(SYSTEM_RESOLV.parent, os.W_OK):
        targets.append(("System (/etc/resolv.conf)", SYSTEM_RESOLV))
    prefix_resolv = Path(os.environ.get("PREFIX", "/data/data/com.termux/files/usr")) / "etc" / "resolv.conf"
    if prefix_resolv.exists() or os.access(prefix_resolv.parent, os.W_OK):
        if prefix_resolv != SYSTEM_RESOLV:
            targets.append((f"Termux ({prefix_resolv})", prefix_resolv))
    if not targets:
        targets.append(("System (/etc/resolv.conf)", SYSTEM_RESOLV))
    return targets


def get_state_dir() -> Path:
    if os.geteuid() == 0 and Path("/etc").exists() and os.access("/etc", os.W_OK):
        return Path("/etc/dnsset")
    return Path.home() / ".config" / "dnsset"


def get_backup_path(resolv_path: Path) -> Path:
    safe_name = "termux_resolv.conf.orig" if "termux" in str(resolv_path) else "resolv.conf.orig"
    return get_state_dir() / safe_name


def ensure_state_dir(resolv_path: Optional[Path] = None) -> None:
    state_dir = get_state_dir()
    state_dir.mkdir(parents=True, exist_ok=True)
    target = resolv_path or detect_default_resolv()
    backup = get_backup_path(target)
    if target.exists() and not backup.exists():
        try:
            shutil.copy2(target, backup)
        except OSError:
            pass
    hosts_bak = state_dir / "hosts.orig"
    if HOSTS_FILE.exists() and not hosts_bak.exists():
        try:
            shutil.copy2(HOSTS_FILE, hosts_bak)
        except OSError:
            pass


def _profiles_file() -> Path:
    return get_state_dir() / "profiles.json"


def load_profiles() -> list[DNSProfile]:
    ensure_state_dir()
    custom_profiles: list[dict] = []
    pfile = _profiles_file()
    if pfile.exists():
        try:
            data = json.loads(pfile.read_text(encoding="utf-8"))
            if isinstance(data, list):
                custom_profiles = data
        except Exception:
            custom_profiles = []

    custom_list: list[DNSProfile] = []
    builtin_list = [DNSProfile(**p) for p in DEFAULT_PROFILES]
    builtin_ids = {p.id for p in builtin_list}

    for cp in custom_profiles:
        if isinstance(cp, dict) and cp.get("id") and cp.get("servers"):
            pid = str(cp["id"])
            if pid in builtin_ids:
                continue
            custom_list.append(
                DNSProfile(
                    id=pid,
                    name=str(cp.get("name", pid)),
                    servers=[str(s) for s in cp["servers"]],
                    ipv6=[str(s) for s in cp.get("ipv6", [])],
                    category=str(cp.get("category", "Свой DNS")),
                    description=str(cp.get("description", "Пользовательский DNS-сервер")),
                    builtin=False,
                )
            )
    # Put user's custom servers first so they are immediately visible!
    return custom_list + builtin_list


def save_custom_profiles(profiles: list[DNSProfile]) -> None:
    ensure_state_dir()
    custom = [
        {
            "id": p.id,
            "name": p.name,
            "servers": p.servers,
            "ipv6": p.ipv6,
            "category": p.category,
            "description": p.description,
            "builtin": False,
        }
        for p in profiles
        if not p.builtin
    ]
    _profiles_file().write_text(json.dumps(custom, indent=2, ensure_ascii=False), encoding="utf-8")


def read_resolv_conf(resolv_path: Optional[Path] = None) -> ResolvConfig:
    target = resolv_path or detect_default_resolv()
    cfg = ResolvConfig()
    if not target.exists():
        return cfg
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    cfg.raw_lines = lines
    for line in lines:
        stripped = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not stripped:
            continue
        parts = stripped.split()
        key = parts[0].lower()
        vals = parts[1:]
        if key == "nameserver" and vals:
            cfg.nameservers.append(vals[0])
        elif key == "search" and vals:
            cfg.search.extend(vals)
        elif key == "domain" and vals:
            cfg.domain = vals[0]
        elif key == "options" and vals:
            cfg.options.extend(vals)
    return cfg


def write_resolv_conf(
    nameservers: list[str],
    search: Optional[list[str]] = None,
    domain: str = "",
    options: Optional[list[str]] = None,
    profile_name: str = "",
    resolv_path: Optional[Path] = None,
) -> None:
    target = resolv_path or detect_default_resolv()
    ensure_state_dir(target)
    lines = [
        f"# Generated by dnsset at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
    ]
    if profile_name:
        lines.append(f"# Profile: {profile_name}")
    if domain:
        lines.append(f"domain {domain}")
    if search:
        lines.append(f"search {' '.join(search)}")
    for ns in nameservers:
        ns = ns.strip()
        if ns:
            lines.append(f"nameserver {ns}")
    if options:
        lines.append(f"options {' '.join(options)}")
    content = "\n".join(lines) + "\n"
    tmp_path = target.with_suffix(".conf.dnsset.tmp")
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, target)


def restore_resolv_backup(resolv_path: Optional[Path] = None) -> bool:
    target = resolv_path or detect_default_resolv()
    backup = get_backup_path(target)
    if not backup.exists():
        return False
    shutil.copy2(backup, target)
    return True


def is_valid_ip(addr: str) -> bool:
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, addr)
            return True
        except OSError:
            continue
    return False


# --- Pure-stdlib DNS wire protocol (works in Termux & Debian without external libs) ---

def _encode_qname(domain: str) -> bytes:
    out = bytearray()
    for label in domain.strip(".").split("."):
        if not label:
            continue
        b = label.encode("idna")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def _decode_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    orig_offset = offset
    seen = set()
    while offset < len(data):
        if offset in seen:
            break
        seen.add(offset)
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                break
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                orig_offset = offset + 2
                jumped = True
            offset = ptr
        else:
            offset += 1
            labels.append(data[offset : offset + length].decode("utf-8", errors="replace"))
            offset += length
    return (".".join(labels) or "."), (orig_offset if jumped else offset)


def _parse_rdata(data: bytes, rtype: int, offset: int, rdlength: int) -> str:
    rdata = data[offset : offset + rdlength]
    if rtype == 1 and rdlength == 4:
        return socket.inet_ntop(socket.AF_INET, rdata)
    if rtype == 28 and rdlength == 16:
        return socket.inet_ntop(socket.AF_INET6, rdata)
    if rtype in (2, 5, 12):
        name, _ = _decode_name(data, offset)
        return name
    if rtype == 15 and rdlength >= 3:
        pref = struct.unpack("!H", rdata[:2])[0]
        exch, _ = _decode_name(data, offset + 2)
        return f"{pref} {exch}"
    if rtype == 16:
        parts = []
        i = 0
        while i < len(rdata):
            ln = rdata[i]
            i += 1
            parts.append(rdata[i : i + ln].decode("utf-8", errors="replace"))
            i += ln
        return " ".join(parts)
    return rdata.hex()


def query_dns(
    server: str,
    domain: str = "example.com",
    qtype: str = "A",
    timeout: float = 2.0,
) -> LookupResult:
    qtype_u = qtype.upper().strip() or "A"
    qtype_num = QTYPE_MAP.get(qtype_u, 1)
    domain_clean = domain.strip().rstrip(".") or "example.com"

    try:
        tx_id = int.from_bytes(os.urandom(2), "big")
        header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
        question = _encode_qname(domain_clean) + struct.pack("!HH", qtype_num, 1)
        packet = header + question

        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        t0 = time.perf_counter()
        try:
            sock.sendto(packet, (server, 53))
            resp, _ = sock.recvfrom(4096)
        finally:
            sock.close()
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)

        if len(resp) < 12:
            raise ValueError("Short DNS response")

        _, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
        rcode_val = flags & 0x000F
        rcode_names = {
            0: "NOERROR",
            1: "FORMERR",
            2: "SERVFAIL",
            3: "NXDOMAIN",
            4: "NOTIMP",
            5: "REFUSED",
        }
        rcode_str = rcode_names.get(rcode_val, f"RCODE({rcode_val})")

        pos = 12
        for _ in range(qdcount):
            _, pos = _decode_name(resp, pos)
            pos += 4

        answers: list[str] = []
        for _ in range(ancount):
            if pos >= len(resp):
                break
            rname, pos = _decode_name(resp, pos)
            if pos + 10 > len(resp):
                break
            rtype, _, ttl, rdlength = struct.unpack("!HHIH", resp[pos : pos + 10])
            pos += 10
            val = _parse_rdata(resp, rtype, pos, rdlength)
            pos += rdlength
            rtype_str = QTYPE_REV.get(rtype, f"TYPE{rtype}")
            answers.append(f"{rname}  {ttl}s  {rtype_str}  {val}")

        return LookupResult(
            domain=domain_clean,
            qtype=qtype_u,
            server=server,
            latency_ms=elapsed_ms,
            answers=answers,
            rcode=rcode_str,
        )
    except socket.timeout:
        return LookupResult(
            domain=domain_clean,
            qtype=qtype_u,
            server=server,
            latency_ms=None,
            answers=[],
            rcode="TIMEOUT",
            error=f"Таймаут ({timeout:.1f}s)",
        )
    except Exception as exc:
        return LookupResult(
            domain=domain_clean,
            qtype=qtype_u,
            server=server,
            latency_ms=None,
            answers=[],
            rcode="ERROR",
            error=str(exc),
        )


def benchmark_profiles(
    profiles: list[DNSProfile],
    domain: str = "example.com",
    timeout: float = 1.8,
) -> list[DNSProfile]:
    def _probe(prof: DNSProfile) -> tuple[str, Optional[float], str]:
        if not prof.servers:
            return prof.id, None, "NO IP"
        res = query_dns(prof.servers[0], domain=domain, qtype="A", timeout=timeout)
        if res.latency_ms is not None and res.rcode == "NOERROR":
            return prof.id, res.latency_ms, "OK"
        if res.latency_ms is not None:
            return prof.id, res.latency_ms, res.rcode
        return prof.id, None, res.rcode

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(12, max(1, len(profiles)))) as pool:
        results = list(pool.map(_probe, profiles))

    by_id = {pid: (lat, status) for pid, lat, status in results}
    for prof in profiles:
        lat, status = by_id.get(prof.id, (None, ""))
        prof.latency_ms = lat
        prof.bench_status = status
    return profiles


def read_hosts() -> list[HostEntry]:
    entries: list[HostEntry] = []
    if not HOSTS_FILE.exists():
        return entries
    lines = HOSTS_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
    host_re = re.compile(r"^(\s*#\s*)?([0-9a-fA-F:.]+)\s+(.+)$")
    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        m = host_re.match(line)
        if not m:
            continue
        prefix_comment, ip_part, rest = m.groups()
        if not is_valid_ip(ip_part):
            continue
        enabled = prefix_comment is None
        comment = ""
        if "#" in rest:
            host_part, comment = rest.split("#", 1)
            comment = comment.strip()
        else:
            host_part = rest
        hostnames = [h.strip() for h in host_part.split() if h.strip()]
        if not hostnames:
            continue
        entries.append(
            HostEntry(
                ip=ip_part,
                hostnames=hostnames,
                comment=comment,
                enabled=enabled,
                line_no=idx,
                raw=line,
            )
        )
    return entries


def _rewrite_hosts(mutator) -> None:
    ensure_state_dir()
    lines = HOSTS_FILE.read_text(encoding="utf-8", errors="replace").splitlines() if HOSTS_FILE.exists() else []
    new_lines = mutator(lines)
    tmp_path = HOSTS_FILE.with_suffix(".dnsset.tmp")
    tmp_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    os.replace(tmp_path, HOSTS_FILE)


def toggle_host_entry(entry: HostEntry) -> None:
    def _mut(lines: list[str]) -> list[str]:
        idx = entry.line_no - 1
        if 0 <= idx < len(lines):
            line = lines[idx]
            if entry.enabled:
                lines[idx] = f"# {line.lstrip()}"
            else:
                lines[idx] = re.sub(r"^\s*#\s*", "", line, count=1)
        return lines

    _rewrite_hosts(_mut)


def add_host_entry(ip: str, hostnames: list[str], comment: str = "") -> None:
    def _mut(lines: list[str]) -> list[str]:
        row = f"{ip:<15} {' '.join(hostnames)}"
        if comment:
            row += f"  # {comment}"
        lines.append(row)
        return lines

    _rewrite_hosts(_mut)


def delete_host_entry(entry: HostEntry) -> None:
    def _mut(lines: list[str]) -> list[str]:
        idx = entry.line_no - 1
        if 0 <= idx < len(lines):
            del lines[idx]
        return lines

    _rewrite_hosts(_mut)


def get_system_info(resolv_path: Optional[Path] = None) -> dict[str, str]:
    target = resolv_path or detect_default_resolv()
    info: dict[str, str] = {"hostname": socket.gethostname(), "target": str(target)}
    if NSSWITCH_FILE.exists():
        for line in NSSWITCH_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip().startswith("hosts:"):
                info["nsswitch_hosts"] = line.strip()
                break
    else:
        info["nsswitch_hosts"] = "(нет)"

    try:
        out = subprocess.check_output(["ip", "-brief", "addr"], stderr=subprocess.DEVNULL, text=True, timeout=2)
        info["interfaces"] = out.strip()
    except Exception:
        info["interfaces"] = "(недоступно)"

    info["resolv_writable"] = "Да" if os.access(target.parent, os.W_OK) else "Нет (нужны права)"
    info["backup_exists"] = "Да" if get_backup_path(target).exists() else "Нет"
    return info
