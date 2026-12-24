"""Завдання 1: Комплексний аналізатор надійності паролів (Варіант 15)."""

import os
import random
import string
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../../")))

from shared.student import STUDENT_NAME, VARIANT_NUMBER


def evaluate_password(
    password: str,
    criteria: dict[str, int | bool],
    forbidden_passwords: set[str],
    all_passwords: list[str],
) -> str:
    """Оцінює надійність окремого пароля згідно із заданими критеріями."""
    min_length = int(criteria["min_length"])

    if password in forbidden_passwords or len(password) < min_length:
        return "Заборонений"

    has_digit = any(ch.isdigit() for ch in password)
    has_upper = any(ch.isupper() for ch in password)
    has_lower = any(ch.islower() for ch in password)
    has_special = any(ch in string.punctuation for ch in password)

    checks = [has_lower]
    if criteria.get("require_digits"):
        checks.append(has_digit)
    if criteria.get("require_upper"):
        checks.append(has_upper)
    if criteria.get("require_special"):
        checks.append(has_special)

    passed_count = sum(checks)
    all_passed = all(checks)
    is_unique = all_passwords.count(password) == 1

    if all_passed and len(password) >= min_length + 4 and is_unique:
        return "Дуже сильний"
    if all_passed:
        return "Сильний"
    if passed_count > 1:
        return "Середній"
    if passed_count >= 1:
        return "Слабкий"
    return "Заборонений"


def run_task1() -> None:
    """Запускає аналіз списку паролів для варіанта 15."""
    print(f"=== Завдання 1 | Студент: {STUDENT_NAME} | Варіант: {VARIANT_NUMBER} ===")

    passwords = [
        "IoT@S3curity",
        "standard",
        "Blockchain@Protect",
        "typical123",
        "AI@Cybersec",
        "normal",
        "Quantum@Crypto",
        "general123",
        "Edge@S3curity",
        "common",
    ]
    criteria: dict[str, int | bool] = {
        "min_length": 8,
        "require_digits": True,
        "require_upper": True,
        "require_special": True,
    }
    forbidden_passwords = {
        "standard",
        "typical123",
        "normal",
        "general123",
        "common",
        "guest",
    }

    random.seed(VARIANT_NUMBER)
    random_indices = [random.randrange(len(passwords)) for _ in range(3)]
    duplicates = [passwords[idx] for idx in random_indices]
    passwords.extend(duplicates)

    print(f"Додані дублікати (індекси {random_indices}): {duplicates}\n")
    header = f"{'№':<4} {'Пароль':<22} {'Довжина':<10} {'Унікальний':<12} {'Оцінка'}"
    print(header)
    print("-" * 68)

    for index, pwd in enumerate(passwords, start=1):
        status = evaluate_password(pwd, criteria, forbidden_passwords, passwords)
        unique_label = "Так" if passwords.count(pwd) == 1 else "Ні (дубль)"
        print(f"{index:<4} {pwd:<22} {len(pwd):<10} {unique_label:<12} {status}")
    print()


if __name__ == "__main__":
    run_task1()
