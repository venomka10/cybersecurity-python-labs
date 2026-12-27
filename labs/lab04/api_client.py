"""HTTP client for NVD CVE API 2.0."""

from __future__ import annotations

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT = (3.05, 10)


class NvdClientError(RuntimeError):
    """Raised when fetching or decoding an NVD API response fails."""


def build_headers() -> dict[str, str]:
    """Build request headers, adding apiKey only when NVD_API_KEY is non-empty."""
    headers = {"Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key
    return headers


def fetch_response(cve_id: str) -> Any:
    """Fetch a single CVE response payload from NVD API 2.0."""
    headers = build_headers()
    try:
        response = requests.get(
            NVD_API_URL,
            params={"cveId": cve_id},
            headers=headers,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
        )
    except requests.exceptions.Timeout as exc:
        raise NvdClientError("Час очікування відповіді від NVD API вичерпано.") from exc
    except requests.exceptions.ConnectionError as exc:
        raise NvdClientError("Не вдалося з'єднатися з NVD API.") from exc
    except requests.exceptions.RequestException as exc:
        raise NvdClientError("Помилка мережевого запиту до NVD API.") from exc

    try:
        response.raise_for_status()
    except requests.exceptions.HTTPError as exc:
        status = response.status_code
        raise NvdClientError(f"NVD API повернув HTTP-помилку {status}.") from exc

    if response.status_code != 200:
        raise NvdClientError(
            f"Очікувався HTTP-статус 200, отримано {response.status_code}."
        )

    try:
        return response.json()
    except (ValueError, requests.exceptions.JSONDecodeError) as exc:
        raise NvdClientError("Відповідь NVD API не є коректним JSON.") from exc
