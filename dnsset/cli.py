"""CLI entry point for dnsset."""

from __future__ import annotations

import argparse
import sys

from . import __version__, dns_core
from .tui import launch_tui


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dnsset",
        description="Удобный TUI и CLI инструмент для управления DNS (Linux и Termux).",
    )
    parser.add_argument("--version", action="version", version=f"dnsset {__version__}")
    parser.add_argument("--status", action="store_true", help="Показать текущие DNS-серверы")
    parser.add_argument("--bench", action="store_true", help="Тест скорости DNS-серверов")
    parser.add_argument("--set", metavar="PROFILE_OR_IP", help="Применить профиль (напр. cloudflare) или IP через запятую")
    parser.add_argument("--add", nargs=2, metavar=("NAME", "IPS"), help="Добавить свой DNS (напр. --add MyDNS 1.1.1.1,8.8.8.8)")
    parser.add_argument("--restore", action="store_true", help="Восстановить оригинальный resolv.conf")

    args = parser.parse_args(argv)
    target = dns_core.detect_default_resolv()

    if args.status:
        cfg = dns_core.read_resolv_conf(target)
        print(f"Target: {target}")
        print("Active nameservers:", ", ".join(cfg.nameservers) or "(none)")
        if cfg.search:
            print("Search:", " ".join(cfg.search))
        if cfg.options:
            print("Options:", " ".join(cfg.options))
        return 0

    if args.bench:
        profiles = dns_core.load_profiles()
        dns_core.benchmark_profiles(profiles)
        profiles.sort(key=lambda p: (p.latency_ms is None, p.latency_ms if p.latency_ms is not None else 99999.0))
        for p in profiles:
            lat = f"{p.latency_ms:.1f} ms" if p.latency_ms is not None else p.bench_status
            print(f"{p.id:<18} {p.name:<26} {', '.join(p.servers):<28} {lat}")
        return 0

    if args.add:
        name, ips_raw = args.add
        ips = [ip.strip() for ip in ips_raw.replace(" ", ",").split(",") if ip.strip()]
        if not ips or not all(dns_core.is_valid_ip(ip) for ip in ips):
            print(f"Некорректные IP: {ips_raw}", file=sys.stderr)
            return 1
        profiles = dns_core.load_profiles()
        pid = "".join(c if c.isalnum() else "-" for c in name.lower()).strip("-") or "custom"
        profiles.insert(0, dns_core.DNSProfile(id=pid, name=name, servers=ips, builtin=False))
        dns_core.save_custom_profiles(profiles)
        print(f"Добавлен профиль '{name}' ({', '.join(ips)})")
        return 0

    if args.restore:
        if dns_core.restore_resolv_backup(target):
            print(f"Восстановлен {target} из бэкапа.")
            return 0
        print("Бэкап не найден.", file=sys.stderr)
        return 1

    if args.set:
        profiles = {p.id: p for p in dns_core.load_profiles()}
        val = args.set.strip()
        if val in profiles:
            p = profiles[val]
            dns_core.write_resolv_conf(p.servers, profile_name=p.name, resolv_path=target)
            print(f"Применён профиль '{p.name}': {', '.join(p.servers)}")
            return 0
        ips = [ip.strip() for ip in val.split(",") if ip.strip()]
        if ips and all(dns_core.is_valid_ip(ip) for ip in ips):
            dns_core.write_resolv_conf(ips, profile_name="CLI", resolv_path=target)
            print(f"Применены DNS: {', '.join(ips)}")
            return 0
        print(f"Неизвестный профиль или неверный IP: {val}", file=sys.stderr)
        return 1

    launch_tui()
    return 0
