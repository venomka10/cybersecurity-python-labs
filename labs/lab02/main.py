"""Точка входу ЛР №2: команди demo (Завдання 1) та analyze (Завдання 2)."""

from __future__ import annotations

import argparse
import logging
from datetime import timedelta
from pathlib import Path

from labs.lab02.task1 import Admin, AuditLog, User, UserAccount
from labs.lab02.task2 import analyze_sudo_log, print_summary


def _configure_logging(level_name: str) -> None:
    """Налаштовує формат та рівень логування."""
    level = getattr(logging, level_name.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="[%(levelname)s] %(message)s",
    )


def run_demo() -> None:
    """Демонстрація роботи класів Завдання 1."""
    print("=== Демонстрація Завдання 1 (ООП та модель доступу) ===")

    audit = AuditLog()
    user = User(
        username="emili",
        email="emili.student@example.com",
        password="StrongPassword123!",
    )
    account = UserAccount(user=user, audit_log=audit)
    print(f"Створено користувача: {user}")

    print("\n1. Невдалий вхід (неправильний пароль):")
    ok = account.login("emili", "WrongPass", ip="192.168.1.15")
    print(f"Результат: {ok}, автентифікований: {account.is_authenticated()}")

    print("\n2. Успішний вхід:")
    ok = account.login("emili", "StrongPassword123!", ip="192.168.1.15")
    print(f"Результат: {ok}, автентифікований: {account.is_authenticated()}")

    print("\n3. Зміна email із валідацією:")
    user.email = "emili.cyber@lpnu.ua"
    print(f"Новий валідний email: {user.email}")
    try:
        user.email = "bad_email"
    except ValueError as err:
        print(f"Перехоплено помилку валідації: {err}")

    print("\n4. Робота з правами адміністратора:")
    admin = Admin(
        username="sysadmin",
        email="admin.sec@example.com",
        password="AdminSecret987!",
        permissions=["read_logs"],
    )
    admin.grant_permission("manage_users")
    admin.revoke_permission("read_logs")
    print(admin)
    print(f"Чи є право 'manage_users': {admin.has_permission('manage_users')}")

    print("\n5. Доступ до атрибутів через __getitem__ та __setitem__:")
    print(f"account['user'] -> {account['user'].username}")
    account["timeout_sec"] = 600
    print(f"Оновлений таймаут сесії: {account['timeout_sec']} с")
    try:
        _ = account["password_hash"]
    except KeyError as err:
        print(f"Захищений ключ відхилено (KeyError): {err}")

    print("\n6. Завершення сесії за таймаутом:")
    if account.session is not None:
        account.session.last_activity -= timedelta(seconds=account.timeout_sec + 10)
    print(f"Автентифікований після таймауту: {account.is_authenticated()}")

    print("\n7. Повторний вхід і коректний вихід:")
    account.login("emili", "StrongPassword123!", ip="192.168.1.15")
    account.logout()
    print(f"Автентифікований після logout: {account.is_authenticated()}")

    print("\n=== Записи журналу аудиту (AuditLog) ===")
    print(audit.show_all())


def build_parser() -> argparse.ArgumentParser:
    """Створює парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        description="Лабораторна робота №2: ООП-модель користувача та аудит sudo.log."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser(
        "demo",
        help="Запустити демонстрацію класів Завдання 1.",
    )

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Проаналізувати файл sudo.log (Варіант 15).",
    )
    analyze_parser.add_argument(
        "--sudo-log",
        type=Path,
        default=Path("labs/lab02/data/data_v15/sudo.log"),
        help="Шлях до файлу sudo.log.",
    )
    analyze_parser.add_argument(
        "--alert-commands",
        type=str,
        default="labs/lab02/data/data_v15/alert_commands.txt",
        help="Шлях до файлу зі списком небезпечних команд або перелік через кому.",
    )
    analyze_parser.add_argument(
        "--out-json",
        type=Path,
        default=Path("labs/lab02/data/sudo_audit_report.json"),
        help="Шлях для збереження JSON-звіту.",
    )
    analyze_parser.add_argument(
        "--log-level",
        type=str,
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        help="Рівень логування.",
    )
    return parser


def main() -> None:
    """Головна функція запуску CLI-утиліти."""
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "demo":
        run_demo()
        return

    _configure_logging(args.log_level)
    logger = logging.getLogger("sudo_audit")
    try:
        report = analyze_sudo_log(
            log_path=args.sudo_log,
            alert_commands_source=args.alert_commands,
            output_json=args.out_json,
            logger=logger,
        )
    except (FileNotFoundError, ValueError) as err:
        logger.error("Помилка виконання аналізу: %s", err)
        raise SystemExit(1) from err

    print_summary(report)


if __name__ == "__main__":
    main()
