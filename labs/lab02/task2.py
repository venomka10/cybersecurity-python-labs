"""Завдання 2 (Варіант 15): аналізатор журналів використання sudo."""

from __future__ import annotations

import json
import logging
import re
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

SUDO_LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\S+)\s+(?P<host>\S+)\s+sudo:\s+"
    r"(?P<user>\S+)\s*:\s*TTY=(?P<tty>[^;]+?)\s*;\s*"
    r"PWD=(?P<pwd>[^;]+?)\s*;\s*USER=(?P<target_user>[^;]+?)\s*;\s*"
    r"COMMAND=(?P<command>.+)$"
)

DEFAULT_ALERT_COMMANDS = [
    "chmod 777",
    "nc",
    "nmap",
    "dd",
    "/etc/shadow",
]


@dataclass
class SudoEntry:
    """Один розібраний запис із журналу sudo."""

    timestamp: str
    host: str
    user: str
    tty: str
    pwd: str
    target_user: str
    command: str


@dataclass
class SecurityAlert:
    """Виявлена підозріла або небезпечна команда."""

    timestamp: str
    user: str
    tty: str
    target_user: str
    command: str
    matched_rules: list[str]


def load_alert_commands(source: str | None) -> list[str]:
    """Завантажує список підозрілих команд із файлу або рядка через кому."""
    if not source:
        return list(DEFAULT_ALERT_COMMANDS)

    path = Path(source)
    if path.is_file():
        lines = path.read_text(encoding="utf-8").splitlines()
        items = [line.strip() for line in lines if line.strip()]
        return items if items else list(DEFAULT_ALERT_COMMANDS)

    items = [item.strip() for item in source.split(",") if item.strip()]
    if not items:
        raise ValueError(f"Не вдалося отримати список команд із {source!r}.")
    return items


def _compile_patterns(commands: list[str]) -> list[tuple[str, re.Pattern[str]]]:
    """Компілює регулярні вирази для пошуку підозрілих команд."""
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for raw in commands:
        escaped = re.escape(raw)
        if raw.isalnum():
            pattern = re.compile(rf"\b{escaped}\b", re.IGNORECASE)
        else:
            flexible = escaped.replace(r"\ ", r"\s+")
            pattern = re.compile(flexible, re.IGNORECASE)
        compiled.append((raw, pattern))
    return compiled


def parse_sudo_line(line: str) -> SudoEntry | None:
    """Розбирає один рядок журналу sudo. Повертає None для некоректних рядків."""
    match = SUDO_LOG_PATTERN.match(line.strip())
    if not match:
        return None
    ts_raw = match.group("timestamp")
    try:
        datetime.fromisoformat(ts_raw)
    except ValueError:
        return None

    return SudoEntry(
        timestamp=ts_raw,
        host=match.group("host"),
        user=match.group("user"),
        tty=match.group("tty").strip(),
        pwd=match.group("pwd").strip(),
        target_user=match.group("target_user").strip(),
        command=match.group("command").strip(),
    )


def analyze_sudo_log(
    log_path: Path,
    alert_commands_source: str | None = None,
    output_json: Path | None = None,
    logger: logging.Logger | None = None,
) -> dict:
    """Аналізує файл sudo.log, виводить зведення та зберігає звіт у JSON."""
    log = logger or logging.getLogger(__name__)

    if not log_path.is_file():
        raise FileNotFoundError(f"Файл журналу не знайдено: {log_path}")

    alert_commands = load_alert_commands(alert_commands_source)
    patterns = _compile_patterns(alert_commands)

    log.info("Читаю журнал sudo із %s...", log_path)
    entries: list[SudoEntry] = []
    skipped_lines = 0

    for line in log_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parsed = parse_sudo_line(line)
        if parsed is None:
            skipped_lines += 1
            log.debug("Пропущено рядок невідомого формату: %s", line)
            continue
        entries.append(parsed)

    log.info(
        "Оброблено записів: %d (пропущено рядків: %d)", len(entries), skipped_lines
    )

    user_counter: Counter[str] = Counter()
    alert_user_counter: Counter[str] = Counter()
    root_executions = 0
    alerts: list[SecurityAlert] = []

    for entry in entries:
        user_counter[entry.user] += 1
        if entry.target_user == "root":
            root_executions += 1

        matched = [name for name, pat in patterns if pat.search(entry.command)]
        if matched:
            alert_user_counter[entry.user] += 1
            alert = SecurityAlert(
                timestamp=entry.timestamp,
                user=entry.user,
                tty=entry.tty,
                target_user=entry.target_user,
                command=entry.command,
                matched_rules=matched,
            )
            alerts.append(alert)
            log.warning(
                "Користувач '%s' виконав небезпечну команду '%s' на TTY=%s (правила: %s)",
                entry.user,
                entry.command,
                entry.tty,
                ", ".join(matched),
            )

    top_users = [
        {
            "user": username,
            "total_commands": count,
            "high_risk_commands": alert_user_counter[username],
        }
        for username, count in user_counter.most_common()
    ]

    report = {
        "log_file": str(log_path),
        "total_commands": len(entries),
        "skipped_lines": skipped_lines,
        "root_executions": root_executions,
        "alert_rules": alert_commands,
        "alerts_count": len(alerts),
        "alerts": [asdict(a) for a in alerts],
        "top_users": top_users,
    }

    if output_json is not None:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(
            json.dumps(report, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        log.info("Звіт аудиту збережено у %s", output_json)

    return report


def print_summary(report: dict) -> None:
    """Виводить короткий підсумок аналізу в консоль."""
    print("\n=== Підсумок аналізу sudo.log ===")
    print(f"Усього команд sudo: {report['total_commands']}")
    print(f"Виконань від імені root: {report['root_executions']}")
    print(f"Виявлено небезпечних команд: {report['alerts_count']}")

    print("\n=== Підозрілі команди ===")
    if not report["alerts"]:
        print("Небезпечних команд не виявлено.")
    else:
        for alert in report["alerts"]:
            rules = ", ".join(alert["matched_rules"])
            print(
                f"[ALERT] {alert['user']} (TTY={alert['tty']}, "
                f"USER={alert['target_user']}): {alert['command']} [{rules}]"
            )

    print("\n=== Топ користувачів sudo ===")
    for idx, item in enumerate(report["top_users"], start=1):
        print(
            f"{idx}. {item['user']}: {item['total_commands']} команд "
            f"(ризикових: {item['high_risk_commands']})"
        )
