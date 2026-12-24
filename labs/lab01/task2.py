"""Завдання 2: Багаторівнева система контролю доступу (Варіант 15)."""

import os
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../../")))

from shared.student import STUDENT_NAME, VARIANT_NUMBER


def check_access(
    username: str,
    resource_level: int,
    users: dict[str, dict[str, str | int | bool]],
    blocked_users: set[str],
) -> tuple[str, str]:
    """Перевіряє право доступу користувача до ресурсу заданого рівня."""
    user_info = users.get(username)
    if user_info is None:
        return "DENY", "User not found"
    if username in blocked_users:
        return "DENY", "User is blocked"
    if not user_info.get("active", False):
        return "DENY", "Account inactive"

    clearance = int(user_info.get("clearance", 0))
    if clearance >= resource_level:
        return "ALLOW", ""
    return "DENY", "Insufficient clearance"


def run_task2() -> None:
    """Демонструє перелік ресурсів та перевірку доступу для варіанта 15."""
    print(f"=== Завдання 2 | Студент: {STUDENT_NAME} | Варіант: {VARIANT_NUMBER} ===")

    users: dict[str, dict[str, str | int | bool]] = {
        "quantum_researcher": {
            "role": "quantum_security",
            "clearance": 4,
            "department": "Quantum Research",
            "active": True,
        },
        "post_quantum_dev": {
            "role": "pq_cryptographer",
            "clearance": 4,
            "department": "Post-Quantum",
            "active": True,
        },
        "network_security": {
            "role": "network_security",
            "clearance": 3,
            "department": "Network Security",
            "active": True,
        },
        "crypto_intern": {
            "role": "crypto_intern",
            "clearance": 1,
            "department": "Internship",
            "active": True,
        },
        "quantum_sim": {
            "role": "simulator",
            "clearance": 2,
            "department": "Simulation",
            "active": False,
        },
    }

    resources = [
        ("quantum_algorithms", 4),
        ("pq_implementations", 4),
        ("network_protocols", 3),
        ("learning_materials", 1),
        ("quantum_keys", 4),
        ("educational_content", 1),
        ("hybrid_systems", 3),
        ("quantum_computers", 4),
        ("crypto_libraries", 2),
        ("tutorials", 1),
    ]

    security_levels = (
        "Educational",
        "Research",
        "Classified Research",
        "Quantum Secure",
    )
    blocked_users = {"quantum_sim", "quantum_attack", "algorithm_theft"}

    print("Ресурси системи та їхні рівні безпеки:")
    for res_name, level in resources:
        level_name = security_levels[level - 1]
        print(f" - {res_name}: {level_name} (рівень {level})")

    print("\nРезультати перевірки доступу:")
    test_users = [*users.keys(), "unknown_hacker"]
    for username in test_users:
        for res_name, res_level in resources:
            decision, reason = check_access(username, res_level, users, blocked_users)
            if decision == "ALLOW":
                print(f"user={username} resource={res_name} -> ALLOW")
            else:
                print(f"user={username} resource={res_name} -> DENY ({reason})")
    print()


if __name__ == "__main__":
    run_task2()
