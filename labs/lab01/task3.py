"""Завдання 3: Хешування SHA-1, CSV-база та JSON-логування (Варіант 15)."""

import csv
import functools
import hashlib
import json
import os
import sys
from collections.abc import Callable
from datetime import datetime
from typing import Any

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../../")))

from shared.student import STUDENT_NAME, VARIANT_NUMBER

MIN_PASSWORD_LENGTH = 9
PERSONAL_SALT = f"{VARIANT_NUMBER:05d}"  # "00015" для 15 варіанта
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
USERS_CSV_PATH = os.path.join(DATA_DIR, "users.csv")
LOG_JSON_PATH = os.path.join(DATA_DIR, "log.json")


class ValidationError(Exception):
    """Власний виняток для помилок валідації довжини пароля."""


def generate_hash(password: str, salt: str = "00000") -> str:
    """Повертає SHA-1 хеш конкатенації пароля та солі."""
    if not password or not salt:
        raise ValueError("Пароль та сіль не можуть бути порожніми.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"Пароль закороткий (мінімум {MIN_PASSWORD_LENGTH} символів)."
        )

    salted_value = f"{password}{salt}".encode()
    return hashlib.sha1(salted_value).hexdigest()


def create_user(username: str, password: str) -> tuple[str, str]:
    """Створює запис користувача у форматі (username, hash_value)."""
    if not username:
        raise ValueError("Логін користувача не може бути порожнім.")
    hash_value = generate_hash(password, PERSONAL_SALT)
    return username, hash_value


def create_users(users_list: tuple[tuple[str, str], ...]) -> None:
    """Створює CSV-базу користувачів у теці data."""
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(USERS_CSV_PATH, mode="w", encoding="utf-8", newline="") as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow(["username", "password_hash"])
        for username, password in users_list:
            user_record = create_user(username, password)
            writer.writerow(user_record)


def load_users_db() -> list[tuple[str, str]]:
    """Зчитує базу користувачів із CSV-файлу у список кортежів."""
    users_db: list[tuple[str, str]] = []
    with open(USERS_CSV_PATH, mode="r", encoding="utf-8", newline="") as csv_file:
        reader = csv.reader(csv_file)
        next(reader, None)
        for row in reader:
            if len(row) == 2:
                users_db.append((row[0], row[1]))
    return users_db


def log_event(func: Callable[..., bool]) -> Callable[..., bool]:
    """Декоратор для запису кожної спроби входу у JSON-журнал."""

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> bool:
        username = str(args[0]) if args else str(kwargs.get("username", "unknown"))
        result_status = "failure"
        try:
            is_authenticated = func(*args, **kwargs)
            result_status = "success" if is_authenticated else "failure"
            return is_authenticated
        finally:
            os.makedirs(DATA_DIR, exist_ok=True)
            masked_kwargs = {
                k: ("***" if k == "password" else v) for k, v in kwargs.items()
            }
            log_entry = {
                "event": "login",
                "user": username,
                "result": result_status,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "args": [username, "***"],
                "kwargs": masked_kwargs,
            }
            existing_logs: list[dict[str, Any]] = []
            if os.path.exists(LOG_JSON_PATH):
                try:
                    with open(LOG_JSON_PATH, mode="r", encoding="utf-8") as log_file:
                        loaded = json.load(log_file)
                        if isinstance(loaded, list):
                            existing_logs = loaded
                except (json.JSONDecodeError, OSError):
                    existing_logs = []

            existing_logs.append(log_entry)
            with open(LOG_JSON_PATH, mode="w", encoding="utf-8") as log_file:
                json.dump(existing_logs, log_file, ensure_ascii=False, indent=4)

    return wrapper


@log_event
def login(username: str, password: str, users_db: list[tuple[str, str]]) -> bool:
    """Перевіряє облікові дані користувача за збереженим хешем."""
    if not username or not password:
        raise ValueError("Логін і пароль не можуть бути порожніми.")

    try:
        candidate_hash = generate_hash(password, PERSONAL_SALT)
    except ValidationError:
        return False

    for stored_user, stored_hash in users_db:
        if stored_user == username and stored_hash == candidate_hash:
            return True
    return False


def main() -> None:
    """Головна функція демонстрації роботи реєстрації, БД та входу."""
    print(f"=== Завдання 3 | Студент: {STUDENT_NAME} | Варіант: {VARIANT_NUMBER} ===")
    print(
        f"Алгоритм: sha1 | Мін. довжина: {MIN_PASSWORD_LENGTH} "
        f"| Сіль: '{PERSONAL_SALT}'\n"
    )

    users_to_register = (
        ("q_researcher", "Quantum@2026"),
        ("pq_dev", "PostQuant#99"),
        ("net_sec", "NetShield!1"),
        ("crypto_analyst", "CipherKey@88"),
        ("soc_lead", "AlertWatch#7"),
        ("audit_pro", "SecureLog!23"),
        ("key_master", "MasterVault@1"),
        ("cyber_ops", "DefenseGrid#9"),
        ("iot_guard", "SmartNode!45"),
        ("zero_trust", "VerifyAlways@2"),
    )

    try:
        create_users(users_to_register)
        users_db = load_users_db()

        print(f"{'Логін':<18} {'SHA-1 Хеш пароля (із сіллю)'}")
        print("-" * 62)
        for user, pwd_hash in users_db:
            print(f"{user:<18} {pwd_hash}")

        print("\nТестування автентифікації:")
        attempts = [
            ("q_researcher", "Quantum@2026"),
            ("pq_dev", "WrongPass!123"),
            ("net_sec", "short"),
            ("unknown_user", "SomePassword@1"),
        ]
        for user, pwd in attempts:
            status = login(user, pwd, users_db)
            outcome = "УСПІХ" if status else "ВІДМОВА"
            print(f"Спроба входу '{user}': {outcome}")

        print(f"\nЖурнал подій збережено у: {LOG_JSON_PATH}")

    except (
        OSError,
        FileNotFoundError,
        PermissionError,
        ValidationError,
        ValueError,
    ) as err:
        print(f"Помилка виконання: {err}")


if __name__ == "__main__":
    main()
