"""Завдання 1: модель користувача, адміністратора, сесії та журналу аудиту."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

PBKDF2_ITERATIONS = 100_000
SALT_SIZE_BYTES = 16
SESSION_TIMEOUT_SEC = 900

EMAIL_PATTERN = re.compile(
    r"^[A-Za-z][A-Za-z0-9._-]{2,63}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"
)


def _utc_now() -> datetime:
    """Повертає поточний час у часовому поясі UTC."""
    return datetime.now(UTC)


class User:
    """Базова модель користувача з безпечним зберіганням пароля."""

    def __init__(
        self,
        username: str,
        email: str,
        password: str,
        role: str = "user",
        active: bool = True,
    ) -> None:
        self.username = username
        self.email = email
        self.role = role
        self.active = active
        self.__password_salt: bytes = b""
        self.__password_hash: bytes = b""
        self.set_password(password)

    @property
    def email(self) -> str:
        """Повертає електронну адресу користувача."""
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        """Перевіряє формат email через регулярний вираз і зберігає його."""
        if not isinstance(value, str) or not EMAIL_PATTERN.match(value):
            raise ValueError(f"Некоректний формат email: {value!r}")
        self._email = value

    def set_password(self, password: str) -> None:
        """Генерує випадкову сіль та хешує пароль через PBKDF2-HMAC-SHA256."""
        if not isinstance(password, str) or not password:
            raise ValueError("Пароль не може бути порожнім.")
        salt = os.urandom(SALT_SIZE_BYTES)
        pwd_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
        )
        self.__password_salt = salt
        self.__password_hash = pwd_hash

    def check_password(self, password: str) -> bool:
        """Перевіряє пароль за допомогою захищеного порівняння compare_digest."""
        if not isinstance(password, str) or not self.__password_hash:
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.__password_salt,
            PBKDF2_ITERATIONS,
        )
        return hmac.compare_digest(candidate, self.__password_hash)

    def deactivate(self) -> None:
        """Деактивує обліковий запис користувача."""
        self.active = False

    def __str__(self) -> str:
        status = "активний" if self.active else "деактивований"
        return (
            f"User(username={self.username}, email={self.email}, "
            f"role={self.role}, status={status})"
        )


class Admin(User):
    """Модель адміністратора, що наслідує User та додає керування правами."""

    def __init__(
        self,
        username: str,
        email: str,
        password: str,
        permissions: set[str] | list[str] | None = None,
        active: bool = True,
    ) -> None:
        super().__init__(
            username=username,
            email=email,
            password=password,
            role="admin",
            active=active,
        )
        self.permissions: set[str] = set(permissions) if permissions else set()

    def grant_permission(self, permission: str) -> None:
        """Надає адміністратору вказане право."""
        if not isinstance(permission, str) or not permission.strip():
            raise ValueError("Назва дозволу має бути непорожнім рядком.")
        self.permissions.add(permission.strip())

    def revoke_permission(self, permission: str) -> None:
        """Забирає в адміністратора вказане право."""
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        """Перевіряє наявність права у адміністратора."""
        return permission in self.permissions

    def __str__(self) -> str:
        perms = ", ".join(sorted(self.permissions)) if self.permissions else "немає"
        return f"{super().__str__()}, permissions=[{perms}]"


@dataclass
class AuditRecord:
    """Один запис у журналі аудиту подій безпеки."""

    timestamp: datetime
    username: str
    action: str

    def __str__(self) -> str:
        ts = self.timestamp.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        return f"[{ts}] user={self.username} action={self.action}"


@dataclass
class Session:
    """Активна сесія користувача з контролем таймауту."""

    ip: str
    login_time: datetime = field(default_factory=_utc_now)
    last_activity: datetime = field(default_factory=_utc_now)

    def touch(self) -> None:
        """Оновлює час останньої активності сесії."""
        self.last_activity = _utc_now()

    def is_active(self, timeout_sec: int = SESSION_TIMEOUT_SEC) -> bool:
        """Перевіряє, чи не завершився термін дії сесії."""
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним числом.")
        elapsed = _utc_now() - self.last_activity
        return elapsed < timedelta(seconds=timeout_sec)


class AuditLog:
    """Журнал подій входу, виходу та дій користувачів."""

    def __init__(self) -> None:
        self.records: list[AuditRecord] = []

    def add_log(self, username: str, action: str) -> None:
        """Додає новий запис у журнал без збереження паролів."""
        self.records.append(
            AuditRecord(timestamp=_utc_now(), username=username, action=action)
        )

    def show_all(self) -> str:
        """Повертає текстове представлення всіх записів журналу."""
        if not self.records:
            return "Журнал аудиту порожній."
        return "\n".join(str(record) for record in self.records)


class UserAccount:
    """Об'єднує User, Session та AuditLog (композиція)."""

    _ALLOWED_KEYS: ClassVar[dict[str, type | tuple[type, ...]]] = {
        "user": User,
        "session": (Session, type(None)),
        "audit_log": AuditLog,
        "timeout_sec": int,
    }

    def __init__(
        self,
        user: User,
        audit_log: AuditLog | None = None,
        session: Session | None = None,
        timeout_sec: int = SESSION_TIMEOUT_SEC,
    ) -> None:
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним числом.")
        self.user = user
        self.audit_log = audit_log if audit_log is not None else AuditLog()
        self.session = session
        self.timeout_sec = timeout_sec

    def login(self, username: str, password: str, ip: str) -> bool:
        """Виконує вхід користувача, створює сесію та записує подію в аудит."""
        if (
            self.user.active
            and username == self.user.username
            and self.user.check_password(password)
        ):
            self.session = Session(ip=ip)
            self.session.touch()
            self.audit_log.add_log(username, "login_success")
            return True

        self.audit_log.add_log(username, "login_failure")
        return False

    def is_authenticated(self) -> bool:
        """Перевіряє, чи існує сесія і чи не минув її таймаут."""
        if self.session is None:
            return False
        return self.session.is_active(self.timeout_sec)

    def logout(self) -> None:
        """Завершує активну сесію та фіксує вихід у журналі аудиту."""
        if self.session is not None:
            self.session = None
            self.audit_log.add_log(self.user.username, "logout")

    def __getitem__(self, key: str) -> Any:
        if key not in self._ALLOWED_KEYS:
            raise KeyError(f"Недозволений або невідомий ключ: {key!r}")
        return getattr(self, key)

    def __setitem__(self, key: str, value: Any) -> None:
        if key not in self._ALLOWED_KEYS:
            raise KeyError(f"Недозволений або невідомий ключ: {key!r}")
        expected_type = self._ALLOWED_KEYS[key]
        if key == "timeout_sec" and (isinstance(value, bool) or value <= 0):
            raise TypeError("timeout_sec має бути додатним цілим числом.")
        if not isinstance(value, expected_type):
            raise TypeError(
                f"Неправильний тип для ключа {key!r}: очікувався {expected_type}."
            )
        setattr(self, key, value)
