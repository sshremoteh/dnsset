"""Termux-friendly, single-column adaptive curses TUI for dnsset."""

from __future__ import annotations

import curses
import re
from pathlib import Path
from typing import Optional

from . import dns_core


class MenuTUI:
    QTYPES = ["A", "AAAA", "MX", "TXT", "NS", "CNAME"]

    def __init__(self, stdscr: curses.window) -> None:
        self.stdscr = stdscr
        self.targets = dns_core.get_available_targets()
        self.target_idx = 0
        self.resolv_path: Path = self.targets[0][1]

        self.profiles = dns_core.load_profiles()
        self.resolv = dns_core.read_resolv_conf(self.resolv_path)
        self.include_ipv6 = False
        self.status_msg = ""
        self.status_err = False

        self._init_colors()

    def _safe_curs_set(self, vis: int) -> None:
        try:
            curses.curs_set(vis)
        except curses.error:
            pass

    def _init_colors(self) -> None:
        self._safe_curs_set(0)
        curses.use_default_colors()
        if curses.has_colors():
            curses.init_pair(1, curses.COLOR_BLACK, curses.COLOR_CYAN)    # Banner
            curses.init_pair(2, curses.COLOR_CYAN, -1)                     # Accent
            curses.init_pair(3, curses.COLOR_GREEN, -1)                    # Active / Fast / OK
            curses.init_pair(4, curses.COLOR_YELLOW, -1)                   # Warn / Medium
            curses.init_pair(5, curses.COLOR_RED, -1)                      # Error / Slow
            curses.init_pair(6, curses.COLOR_BLACK, curses.COLOR_WHITE)    # Selected item
            curses.init_pair(7, curses.COLOR_MAGENTA, -1)                  # Custom tag

    def set_status(self, msg: str, error: bool = False) -> None:
        self.status_msg = msg
        self.status_err = error

    def refresh_resolv(self) -> None:
        self.resolv = dns_core.read_resolv_conf(self.resolv_path)

    def _active_profile(self) -> Optional[dns_core.DNSProfile]:
        cur = self.resolv.nameservers
        if not cur:
            return None
        for p in self.profiles:
            if p.servers and cur[: len(p.servers)] == p.servers:
                return p
        return None

    def _addstr(self, y: int, x: int, text: str, attr: int = 0) -> None:
        h, w = self.stdscr.getmaxyx()
        if y < 0 or y >= h or x >= w:
            return
        max_len = w - x - 1
        if max_len <= 0:
            return
        try:
            self.stdscr.addnstr(y, x, text, max_len, attr)
        except curses.error:
            pass

    def _draw_top_bar(self, subtitle: str = "") -> int:
        """Draw adaptive top header and return next available row."""
        h, w = self.stdscr.getmaxyx()
        title = " dnsset — Управление DNS "
        if subtitle:
            title = f" dnsset › {subtitle} "
        self._addstr(0, 0, " " * (w - 1), curses.color_pair(1))
        self._addstr(0, 0, title, curses.color_pair(1) | curses.A_BOLD)

        act = self._active_profile()
        ns_str = ", ".join(self.resolv.nameservers) if self.resolv.nameservers else "(не задан)"
        if act:
            dns_line = f"DNS: {act.name} ({ns_str})"
        else:
            dns_line = f"DNS: {ns_str}"

        self._addstr(1, 1, dns_line, curses.color_pair(3) | curses.A_BOLD)
        target_label = self.targets[self.target_idx][0]
        self._addstr(2, 1, f"Файл: {target_label}", curses.A_DIM)
        self._addstr(3, 0, "─" * max(1, w - 1), curses.color_pair(2))
        return 4

    def _draw_bottom_bar(self, hint: str) -> None:
        h, w = self.stdscr.getmaxyx()
        if self.status_msg and h >= 6:
            attr = curses.color_pair(5) if self.status_err else curses.color_pair(3)
            self._addstr(h - 2, 1, self.status_msg, attr | curses.A_BOLD)
        self._addstr(h - 1, 0, " " * (w - 1), curses.color_pair(1))
        self._addstr(h - 1, 1, hint, curses.color_pair(1))

    def _input_box(self, title: str, label: str, initial: str = "", required: bool = False) -> Optional[str]:
        """Clean, Termux-friendly input dialog."""
        buf = list(initial)
        pos = len(buf)
        self._safe_curs_set(1)
        try:
            while True:
                self.stdscr.erase()
                y = self._draw_top_bar(title)
                h, w = self.stdscr.getmaxyx()
                self._addstr(y + 1, 2, label, curses.A_BOLD)
                field_w = max(20, w - 6)
                text = "".join(buf)
                offset = max(0, pos - field_w + 1)
                visible = text[offset : offset + field_w]
                self._addstr(y + 3, 2, " " * field_w, curses.A_UNDERLINE)
                self._addstr(y + 3, 2, visible, curses.A_UNDERLINE)
                self._draw_bottom_bar("Enter: Подтвердить   Esc: Отмена")
                try:
                    self.stdscr.move(y + 3, 2 + pos - offset)
                except curses.error:
                    pass
                self.stdscr.refresh()

                ch = self.stdscr.get_wch()
                if ch in ("\n", "\r", curses.KEY_ENTER):
                    res = "".join(buf).strip()
                    if required and not res:
                        self.set_status("Поле не может быть пустым", error=True)
                        continue
                    self.status_msg = ""
                    return res
                if ch == "\x1b":
                    self.status_msg = ""
                    return None
                if ch in (curses.KEY_BACKSPACE, "\b", "\x7f"):
                    if pos > 0:
                        buf.pop(pos - 1)
                        pos -= 1
                elif ch == curses.KEY_DC:
                    if pos < len(buf):
                        buf.pop(pos)
                elif ch == curses.KEY_LEFT:
                    pos = max(0, pos - 1)
                elif ch == curses.KEY_RIGHT:
                    pos = min(len(buf), pos + 1)
                elif ch == curses.KEY_HOME:
                    pos = 0
                elif ch == curses.KEY_END:
                    pos = len(buf)
                elif isinstance(ch, str) and ch.isprintable():
                    buf.insert(pos, ch)
                    pos += 1
        finally:
            self._safe_curs_set(0)

    def _confirm(self, title: str, question: str) -> bool:
        while True:
            self.stdscr.erase()
            y = self._draw_top_bar(title)
            self._addstr(y + 1, 2, question, curses.A_BOLD)
            self._addstr(y + 3, 2, "[Y / Enter] Да      [N / Esc] Нет", curses.color_pair(4))
            self._draw_bottom_bar("Подтвердите действие")
            self.stdscr.refresh()
            ch = self.stdscr.getch()
            if ch in (ord("y"), ord("Y"), ord("д"), ord("Д"), 10, 13, curses.KEY_ENTER):
                return True
            if ch in (ord("n"), ord("N"), ord("н"), ord("Н"), 27, ord("q"), ord("Q")):
                return False

    def _wait_key(self, title: str, lines: list[tuple[str, int]]) -> None:
        scroll = 0
        while True:
            self.stdscr.erase()
            y = self._draw_top_bar(title)
            h, _ = self.stdscr.getmaxyx()
            avail = max(3, h - y - 2)
            for i in range(avail):
                idx = scroll + i
                if idx >= len(lines):
                    break
                txt, attr = lines[idx]
                self._addstr(y + i, 2, txt, attr)
            self._draw_bottom_bar("↑/↓: Прокрутка   Enter/Esc/q: Назад")
            self.stdscr.refresh()
            ch = self.stdscr.getch()
            if ch in (curses.KEY_UP, ord("k")) and scroll > 0:
                scroll -= 1
            elif ch in (curses.KEY_DOWN, ord("j")) and scroll + avail < len(lines):
                scroll += 1
            elif ch in (10, 13, curses.KEY_ENTER, 27, ord("q"), ord("Q"), ord("0")):
                return

    def _apply_servers(self, servers: list[str], name: str) -> None:
        try:
            dns_core.write_resolv_conf(
                nameservers=servers,
                search=self.resolv.search,
                domain=self.resolv.domain,
                options=self.resolv.options,
                profile_name=name,
                resolv_path=self.resolv_path,
            )
            self.refresh_resolv()
            self.set_status(f"Применено: {name} ({', '.join(servers)})")
        except Exception as exc:
            self.set_status(f"Ошибка записи: {exc}", error=True)

    # --- Screens ---

    def screen_main(self) -> None:
        items = [
            ("1", "Выбрать и применить DNS"),
            ("2", "+ Добавить свой DNS сервер"),
            ("3", "Мои DNS серверы (изменить / удалить)"),
            ("4", "Ввести IP вручную (быстро)"),
            ("5", "Тест скорости DNS (Benchmark)"),
            ("6", "Проверить домен (DNS Lookup)"),
            ("7", "Редактор /etc/hosts"),
            ("8", "Настройки, Цель (System/Termux) и Бэкап"),
            ("0", "Выход"),
        ]
        idx = 0
        while True:
            self.stdscr.erase()
            y = self._draw_top_bar("Главное меню")
            h, w = self.stdscr.getmaxyx()
            for i, (key, label) in enumerate(items):
                row_y = y + 1 + i
                if row_y >= h - 2:
                    break
                text = f" [{key}] {label}"
                if i == idx:
                    self._addstr(row_y, 1, f"{text:<{max(10, w - 3)}}", curses.color_pair(6) | curses.A_BOLD)
                elif key == "2":
                    self._addstr(row_y, 1, text, curses.color_pair(3) | curses.A_BOLD)
                else:
                    self._addstr(row_y, 1, text)

            self._draw_bottom_bar("↑/↓ или 1-8: Выбор   Enter: Открыть   0/q: Выход")
            self.stdscr.refresh()

            ch = self.stdscr.getch()
            if ch == curses.KEY_RESIZE:
                continue
            if ch in (curses.KEY_UP, ord("k")):
                idx = (idx - 1) % len(items)
            elif ch in (curses.KEY_DOWN, ord("j")):
                idx = (idx + 1) % len(items)
            elif ch in (ord("0"), ord("q"), ord("Q")):
                return
            elif ord("1") <= ch <= ord("8"):
                idx = ch - ord("1")
                self._dispatch_main(idx)
            elif ch in (10, 13, curses.KEY_ENTER):
                if items[idx][0] == "0":
                    return
                self._dispatch_main(idx)

    def _dispatch_main(self, idx: int) -> None:
        self.status_msg = ""
        if idx == 0:
            self.screen_select_dns()
        elif idx == 1:
            self.screen_add_custom()
        elif idx == 2:
            self.screen_manage_custom()
        elif idx == 3:
            self.screen_manual_ip()
        elif idx == 4:
            self.screen_benchmark()
        elif idx == 5:
            self.screen_lookup()
        elif idx == 6:
            self.screen_hosts()
        elif idx == 7:
            self.screen_settings()

    def screen_select_dns(self) -> None:
        idx = 0
        scroll = 0
        while True:
            self.stdscr.erase()
            y = self._draw_top_bar("Выбор DNS")
            h, w = self.stdscr.getmaxyx()
            avail = max(3, h - y - 5)

            if idx < scroll:
                scroll = idx
            elif idx >= scroll + avail:
                scroll = idx - avail + 1

            act = self._active_profile()
            act_id = act.id if act else None

            for i in range(avail):
                p_idx = scroll + i
                if p_idx >= len(self.profiles):
                    break
                p = self.profiles[p_idx]
                mark = "●" if p.id == act_id else " "
                tag = "[Свой] " if not p.builtin else ""
                lat = f" {p.latency_ms:.0f}ms" if p.latency_ms is not None else (f" {p.bench_status}" if p.bench_status else "")
                ips = ", ".join(p.servers)
                line = f" {mark} {tag}{p.name} ({ips}){lat}"

                if p_idx == idx:
                    attr = curses.color_pair(6) | curses.A_BOLD
                elif p.id == act_id:
                    attr = curses.color_pair(3) | curses.A_BOLD
                elif not p.builtin:
                    attr = curses.color_pair(7)
                else:
                    attr = curses.A_NORMAL
                self._addstr(y + i, 1, f"{line:<{max(10, w - 3)}}", attr)

            if self.profiles:
                sel = self.profiles[idx]
                info_y = y + avail + 1
                if info_y < h - 2:
                    self._addstr(info_y, 1, f"Описание: {sel.description or sel.category}", curses.A_DIM)
                if info_y + 1 < h - 2:
                    ip6 = ", ".join(sel.ipv6) if sel.ipv6 else "нет"
                    mode = "ВКЛ" if self.include_ipv6 else "ВЫКЛ"
                    self._addstr(info_y + 1, 1, f"IPv6: {ip6}  [I: прим. IPv6 = {mode}]", curses.A_DIM)

            self._draw_bottom_bar("Enter: Применить  B: Пинг  A: +Свой  I: IPv6  Esc/q: Назад")
            self.stdscr.refresh()

            ch = self.stdscr.getch()
            if ch == curses.KEY_RESIZE:
                continue
            if ch in (27, ord("q"), ord("Q"), ord("0")):
                return
            if ch in (curses.KEY_UP, ord("k")) and self.profiles:
                idx = (idx - 1) % len(self.profiles)
            elif ch in (curses.KEY_DOWN, ord("j")) and self.profiles:
                idx = (idx + 1) % len(self.profiles)
            elif ch in (10, 13, curses.KEY_ENTER) and self.profiles:
                sel = self.profiles[idx]
                servers = list(sel.servers)
                if self.include_ipv6 and sel.ipv6:
                    servers.extend(sel.ipv6)
                self._apply_servers(servers, sel.name)
            elif ch in (ord("i"), ord("I")):
                self.include_ipv6 = not self.include_ipv6
            elif ch in (ord("b"), ord("B")):
                self.set_status("Замеряем задержку серверов...")
                self._draw_bottom_bar("Подождите...")
                self.stdscr.refresh()
                dns_core.benchmark_profiles(self.profiles)
                self.set_status("Замер завершён.")
            elif ch in (ord("a"), ord("A")):
                self.screen_add_custom()
                idx = 0

    def screen_add_custom(self) -> None:
        name = self._input_box("Добавить свой DNS", "Название сервера (например: My Home DNS):", required=True)
        if not name:
            return

        while True:
            ip1 = self._input_box("Добавить свой DNS", "Основной IPv4 адрес (например: 1.1.1.1):", required=True)
            if ip1 is None:
                return
            if dns_core.is_valid_ip(ip1):
                break
            self.set_status(f"Некорректный IP: {ip1}", error=True)

        servers = [ip1]
        while True:
            ip2 = self._input_box("Добавить свой DNS", "Запасной IPv4 (Enter чтобы пропустить):")
            if ip2 is None:
                return
            if not ip2:
                break
            if dns_core.is_valid_ip(ip2):
                servers.append(ip2)
                break
            self.set_status(f"Некорректный IP: {ip2}", error=True)

        ipv6_list: list[str] = []
        while True:
            ip6 = self._input_box("Добавить свой DNS", "IPv6 адрес (Enter чтобы пропустить):")
            if ip6 is None:
                return
            if not ip6:
                break
            if dns_core.is_valid_ip(ip6):
                ipv6_list.append(ip6)
                break
            self.set_status(f"Некорректный IPv6: {ip6}", error=True)

        desc = self._input_box("Добавить свой DNS", "Заметка / Описание (необязательно):", "Пользовательский DNS") or ""

        pid = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "custom"
        existing = {p.id for p in self.profiles}
        base = pid
        n = 2
        while pid in existing:
            pid = f"{base}-{n}"
            n += 1

        prof = dns_core.DNSProfile(
            id=pid,
            name=name,
            servers=servers,
            ipv6=ipv6_list,
            category="Свой DNS",
            description=desc,
            builtin=False,
        )
        self.profiles.insert(0, prof)
        dns_core.save_custom_profiles(self.profiles)
        self.set_status(f"Сервер '{name}' сохранён!")

        if self._confirm("Применить сейчас?", f"Установить '{name}' ({', '.join(servers)}) как текущий DNS?"):
            self._apply_servers(servers, name)

    def screen_manage_custom(self) -> None:
        idx = 0
        while True:
            customs = [p for p in self.profiles if not p.builtin]
            self.stdscr.erase()
            y = self._draw_top_bar("Мои DNS серверы")
            h, w = self.stdscr.getmaxyx()

            if not customs:
                self._addstr(y + 1, 2, "У вас пока нет добавленных серверов.", curses.A_DIM)
                self._addstr(y + 3, 2, "Нажмите [A] чтобы добавить свой DNS сервер.", curses.color_pair(3))
            else:
                idx = min(idx, len(customs) - 1)
                for i, p in enumerate(customs):
                    if y + i >= h - 3:
                        break
                    line = f" {p.name} — {', '.join(p.servers)}"
                    attr = (curses.color_pair(6) | curses.A_BOLD) if i == idx else curses.A_NORMAL
                    self._addstr(y + i, 1, f"{line:<{max(10, w - 3)}}", attr)

            self._draw_bottom_bar("Enter: Применить  E: Изменить  D: Удалить  A: +Добавить  Esc/q: Назад")
            self.stdscr.refresh()
            ch = self.stdscr.getch()
            if ch in (27, ord("q"), ord("Q"), ord("0")):
                return
            if ch in (curses.KEY_UP, ord("k")) and customs:
                idx = (idx - 1) % len(customs)
            elif ch in (curses.KEY_DOWN, ord("j")) and customs:
                idx = (idx + 1) % len(customs)
            elif ch in (ord("a"), ord("A")):
                self.screen_add_custom()
            elif ch in (10, 13, curses.KEY_ENTER) and customs:
                sel = customs[idx]
                self._apply_servers(sel.servers, sel.name)
            elif ch in (ord("e"), ord("E")) and customs:
                sel = customs[idx]
                new_name = self._input_box("Изменить DNS", "Название:", sel.name, required=True)
                if not new_name:
                    continue
                new_ips_raw = self._input_box("Изменить DNS", "IP адреса (через пробел или запятую):", " ".join(sel.servers), required=True)
                if not new_ips_raw:
                    continue
                ips = [ip.strip() for ip in re.split(r"[\s,]+", new_ips_raw) if ip.strip()]
                if not ips or not all(dns_core.is_valid_ip(ip) for ip in ips):
                    self.set_status("Некорректный IP адрес", error=True)
                    continue
                sel.name = new_name
                sel.servers = ips
                dns_core.save_custom_profiles(self.profiles)
                self.set_status(f"Обновлено: {sel.name}")
            elif ch in (ord("d"), ord("D")) and customs:
                sel = customs[idx]
                if self._confirm("Удалить сервер", f"Удалить '{sel.name}'?"):
                    self.profiles = [p for p in self.profiles if p.id != sel.id]
                    dns_core.save_custom_profiles(self.profiles)
                    self.set_status(f"Удалён '{sel.name}'")

    def screen_manual_ip(self) -> None:
        cur = " ".join(self.resolv.nameservers)
        raw = self._input_box("Быстрый ввод IP", "Введите один или несколько IP через пробел (например: 1.1.1.1 8.8.8.8):", cur, required=True)
        if not raw:
            return
        ips = [ip.strip() for ip in re.split(r"[\s,]+", raw) if ip.strip()]
        bad = [ip for ip in ips if not dns_core.is_valid_ip(ip)]
        if not ips or bad:
            self.set_status(f"Некорректный IP: {', '.join(bad)}", error=True)
            return
        self._apply_servers(ips, "Manual IP")

    def screen_benchmark(self) -> None:
        self.stdscr.erase()
        y = self._draw_top_bar("Тест скорости DNS")
        self._addstr(y + 1, 2, "Отправляем тестовые запросы ко всем DNS серверам...", curses.color_pair(4))
        self._draw_bottom_bar("Подождите 1-2 секунды...")
        self.stdscr.refresh()

        profs = list(self.profiles)
        dns_core.benchmark_profiles(profs)
        profs.sort(key=lambda p: (p.latency_ms is None, p.latency_ms if p.latency_ms is not None else 99999.0))

        idx = 0
        scroll = 0
        while True:
            self.stdscr.erase()
            y = self._draw_top_bar("Результаты теста скорости")
            h, w = self.stdscr.getmaxyx()
            avail = max(3, h - y - 3)
            if idx < scroll:
                scroll = idx
            elif idx >= scroll + avail:
                scroll = idx - avail + 1

            for i in range(avail):
                p_idx = scroll + i
                if p_idx >= len(profs):
                    break
                p = profs[p_idx]
                if p.latency_ms is not None:
                    lat = f"{p.latency_ms:6.1f} ms"
                    c = 3 if p.latency_ms < 60 else (4 if p.latency_ms < 160 else 5)
                else:
                    lat = f"{p.bench_status:>9s}"
                    c = 5
                line = f" {lat}  │ {p.name} ({p.servers[0]})"
                attr = (curses.color_pair(6) | curses.A_BOLD) if p_idx == idx else curses.color_pair(c)
                self._addstr(y + i, 1, f"{line:<{max(10, w - 3)}}", attr)

            self._draw_bottom_bar("Enter: Применить выбранный  R: Повторить  Esc/q: Назад")
            self.stdscr.refresh()
            ch = self.stdscr.getch()
            if ch in (27, ord("q"), ord("Q"), ord("0")):
                return
            if ch in (curses.KEY_UP, ord("k")):
                idx = (idx - 1) % len(profs)
            elif ch in (curses.KEY_DOWN, ord("j")):
                idx = (idx + 1) % len(profs)
            elif ch in (10, 13, curses.KEY_ENTER):
                sel = profs[idx]
                self._apply_servers(sel.servers, sel.name)
                return
            elif ch in (ord("r"), ord("R")):
                dns_core.benchmark_profiles(profs)
                profs.sort(key=lambda p: (p.latency_ms is None, p.latency_ms if p.latency_ms is not None else 99999.0))
                idx = 0

    def screen_lookup(self) -> None:
        domain = "google.com"
        qtype_idx = 0
        srv_idx = 0
        res: Optional[dns_core.LookupResult] = None

        while True:
            self.stdscr.erase()
            y = self._draw_top_bar("Проверка домена (DNS Lookup)")
            h, w = self.stdscr.getmaxyx()
            qtype = self.QTYPES[qtype_idx]
            if srv_idx == 0:
                srv = self.resolv.nameservers[0] if self.resolv.nameservers else "1.1.1.1"
                srv_label = f"Текущий системный ({srv})"
            else:
                p = self.profiles[srv_idx - 1]
                srv = p.servers[0]
                srv_label = f"{p.name} ({srv})"

            self._addstr(y + 1, 2, f"[D] Домен:      {domain}", curses.A_BOLD)
            self._addstr(y + 2, 2, f"[T] Тип записи: {qtype}", curses.A_BOLD)
            self._addstr(y + 3, 2, f"[S] Сервер:     {srv_label}", curses.A_BOLD)
            self._addstr(y + 4, 2, "[Enter] Выполнить запрос", curses.color_pair(3) | curses.A_BOLD)

            if res:
                self._addstr(y + 6, 1, "─" * max(1, w - 3), curses.color_pair(2))
                c = 3 if res.rcode == "NOERROR" else 5
                lat = f"{res.latency_ms:.1f} ms" if res.latency_ms is not None else "—"
                self._addstr(y + 7, 2, f"Статус: {res.rcode} | Время: {lat} | Сервер: {res.server}", curses.color_pair(c) | curses.A_BOLD)
                if res.error:
                    self._addstr(y + 9, 2, f"Ошибка: {res.error}", curses.color_pair(5))
                elif not res.answers:
                    self._addstr(y + 9, 2, "Записи не найдены.", curses.A_DIM)
                else:
                    for i, ans in enumerate(res.answers[: max(1, h - y - 11)]):
                        self._addstr(y + 9 + i, 2, ans)

            self._draw_bottom_bar("D: Домен  T: Тип  S: Сервер  Enter: Запрос  Esc/q: Назад")
            self.stdscr.refresh()
            ch = self.stdscr.getch()
            if ch in (27, ord("q"), ord("Q"), ord("0")):
                return
            if ch in (ord("d"), ord("D")):
                val = self._input_box("DNS Lookup", "Введите домен:", domain, required=True)
                if val:
                    domain = val
            elif ch in (ord("t"), ord("T")):
                qtype_idx = (qtype_idx + 1) % len(self.QTYPES)
            elif ch in (ord("s"), ord("S")):
                srv_idx = (srv_idx + 1) % (len(self.profiles) + 1)
            elif ch in (10, 13, curses.KEY_ENTER):
                res = dns_core.query_dns(srv, domain=domain, qtype=qtype, timeout=2.5)

    def screen_hosts(self) -> None:
        idx = 0
        scroll = 0
        while True:
            hosts = dns_core.read_hosts()
            self.stdscr.erase()
            y = self._draw_top_bar(f"/etc/hosts ({len(hosts)} записей)")
            h, w = self.stdscr.getmaxyx()
            avail = max(3, h - y - 3)
            if hosts:
                idx = min(idx, len(hosts) - 1)
            else:
                idx = 0
            if idx < scroll:
                scroll = idx
            elif idx >= scroll + avail:
                scroll = idx - avail + 1

            for i in range(avail):
                h_idx = scroll + i
                if h_idx >= len(hosts):
                    break
                e = hosts[h_idx]
                st = "[ON ]" if e.enabled else "[OFF]"
                line = f" {st} {e.ip:<16} {' '.join(e.hostnames)}"
                if h_idx == idx:
                    attr = curses.color_pair(6) | curses.A_BOLD
                elif e.enabled:
                    attr = curses.A_NORMAL
                else:
                    attr = curses.A_DIM
                self._addstr(y + i, 1, f"{line:<{max(10, w - 3)}}", attr)

            self._draw_bottom_bar("Space/Enter: Вкл/Выкл  A: Добавить  D: Удалить  Esc/q: Назад")
            self.stdscr.refresh()
            ch = self.stdscr.getch()
            if ch in (27, ord("q"), ord("Q"), ord("0")):
                return
            if ch in (curses.KEY_UP, ord("k")) and hosts:
                idx = (idx - 1) % len(hosts)
            elif ch in (curses.KEY_DOWN, ord("j")) and hosts:
                idx = (idx + 1) % len(hosts)
            elif ch in (ord(" "), 10, 13, curses.KEY_ENTER) and hosts:
                try:
                    dns_core.toggle_host_entry(hosts[idx])
                    self.set_status("Запись переключена")
                except Exception as exc:
                    self.set_status(f"Ошибка: {exc}", error=True)
            elif ch in (ord("a"), ord("A")):
                ip = self._input_box("Добавить в /etc/hosts", "IP адрес (например: 127.0.0.1):", required=True)
                if not ip or not dns_core.is_valid_ip(ip):
                    if ip:
                        self.set_status("Некорректный IP", error=True)
                    continue
                names = self._input_box("Добавить в /etc/hosts", "Домены через пробел:", required=True)
                if not names:
                    continue
                try:
                    dns_core.add_host_entry(ip, names.split())
                    self.set_status(f"Добавлено: {ip} -> {names}")
                except Exception as exc:
                    self.set_status(f"Ошибка: {exc}", error=True)
            elif ch in (ord("d"), ord("D")) and hosts:
                e = hosts[idx]
                if self._confirm("Удалить запись", f"Удалить {e.ip} ({' '.join(e.hostnames)})?"):
                    try:
                        dns_core.delete_host_entry(e)
                        self.set_status("Удалено")
                    except Exception as exc:
                        self.set_status(f"Ошибка: {exc}", error=True)

    def screen_settings(self) -> None:
        while True:
            info = dns_core.get_system_info(self.resolv_path)
            self.stdscr.erase()
            y = self._draw_top_bar("Настройки и Система")
            self._addstr(y + 1, 2, f"[1] Цель редактирования: {self.targets[self.target_idx][0]}", curses.color_pair(2) | curses.A_BOLD)
            self._addstr(y + 2, 2, f"[2] Search домены:       {' '.join(self.resolv.search) or '(нет)'}", curses.A_BOLD)
            self._addstr(y + 3, 2, f"[3] Options:             {' '.join(self.resolv.options) or '(нет)'}", curses.A_BOLD)
            self._addstr(y + 4, 2, f"[4] Показать текущий resolv.conf", curses.A_BOLD)
            self._addstr(y + 5, 2, f"[5] Восстановить оригинал из бэкапа (есть: {info['backup_exists']})", curses.color_pair(4) | curses.A_BOLD)
            self._addstr(y + 7, 2, f"Права на запись: {info['resolv_writable']} | Hostname: {info['hostname']}", curses.A_DIM)
            self._addstr(y + 8, 2, f"nsswitch: {info['nsswitch_hosts']}", curses.A_DIM)

            self._draw_bottom_bar("1-5: Действие   Esc/q/0: Назад")
            self.stdscr.refresh()
            ch = self.stdscr.getch()
            if ch in (27, ord("q"), ord("Q"), ord("0")):
                return
            if ch == ord("1"):
                self.target_idx = (self.target_idx + 1) % len(self.targets)
                self.resolv_path = self.targets[self.target_idx][1]
                self.refresh_resolv()
                self.set_status(f"Цель: {self.targets[self.target_idx][0]}")
            elif ch == ord("2"):
                val = self._input_box("Search домены", "Домены через пробел:", " ".join(self.resolv.search))
                if val is not None:
                    dns_core.write_resolv_conf(
                        self.resolv.nameservers, search=val.split(), domain=self.resolv.domain,
                        options=self.resolv.options, resolv_path=self.resolv_path,
                    )
                    self.refresh_resolv()
                    self.set_status("Search домены обновлены")
            elif ch == ord("3"):
                val = self._input_box("Resolver Options", "Например: ndots:0 timeout:2 attempts:2:", " ".join(self.resolv.options))
                if val is not None:
                    dns_core.write_resolv_conf(
                        self.resolv.nameservers, search=self.resolv.search, domain=self.resolv.domain,
                        options=val.split(), resolv_path=self.resolv_path,
                    )
                    self.refresh_resolv()
                    self.set_status("Options обновлены")
            elif ch == ord("4"):
                raw = [(line, curses.A_NORMAL) for line in (self.resolv.raw_lines or ["(файл пуст)"])]
                self._wait_key(str(self.resolv_path), raw)
            elif ch == ord("5"):
                if self._confirm("Восстановление", f"Восстановить {self.resolv_path} из бэкапа?"):
                    if dns_core.restore_resolv_backup(self.resolv_path):
                        self.refresh_resolv()
                        self.set_status("Оригинал восстановлен!")
                    else:
                        self.set_status("Бэкап не найден", error=True)


def launch_tui() -> None:
    dns_core.ensure_state_dir()
    curses.wrapper(lambda stdscr: MenuTUI(stdscr).screen_main())
