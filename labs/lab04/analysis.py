"""Validation and variant-based analysis of NVD CVE payloads."""

from __future__ import annotations

import math
from typing import Any

ALLOWED_VALUES: dict[str, set[str]] = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}

RULES_BY_VARIANT: dict[int, dict[str, Any]] = {
    1: {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
    2: {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
    3: {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
    4: {"threshold": 8.0, "field": "userInteraction", "expected": "NONE"},
    5: {"threshold": 7.0, "field": "confidentialityImpact", "expected": "HIGH"},
    6: {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
    7: {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
    8: {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
    9: {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
    10: {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
    11: {"threshold": 6.0, "field": "userInteraction", "expected": "REQUIRED"},
    12: {"threshold": 6.0, "field": "confidentialityImpact", "expected": "LOW"},
    13: {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"},
    14: {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"},
    15: {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
}


def validate_variant(variant: Any) -> int:
    """Validate that variant is an integer from 1 to 15 (excluding bool)."""
    if isinstance(variant, bool) or not isinstance(variant, int):
        raise ValueError("Номер варіанта має бути цілим числом від 1 до 15.")
    if not 1 <= variant <= 15:
        raise ValueError("Номер варіанта має бути в діапазоні від 1 до 15.")
    return variant


def _require_optional_non_empty_str(container: dict[str, Any], key: str) -> str | None:
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Поле '{key}' має бути непорожнім рядком.")
    return value


def _extract_en_description(cve: dict[str, Any]) -> str | None:
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("Поле 'descriptions' має бути списком.")
    for item in descriptions:
        if not isinstance(item, dict):
            raise ValueError("Елемент 'descriptions' має бути словником.")
        lang = item.get("lang")
        value = item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError("Поля 'lang' і 'value' в описі мають бути рядками.")
    for item in descriptions:
        if item["lang"] == "en" and item["value"].strip():
            return item["value"]
    return None


def _select_cvss_v31(cve: dict[str, Any]) -> dict[str, Any] | None:
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("Поле 'metrics' має бути словником.")
    if "cvssMetricV31" not in metrics:
        return None
    items = metrics["cvssMetricV31"]
    if not isinstance(items, list):
        raise ValueError("Поле 'cvssMetricV31' має бути списком.")
    if not items:
        return None
    for entry in items:
        if not isinstance(entry, dict):
            raise ValueError("Елемент 'cvssMetricV31' має бути словником.")
    for entry in items:
        if entry.get("type") == "Primary":
            return entry
    return items[0]


def _validate_score(value: Any) -> float | int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("Поле 'baseScore' має бути числом.")
    if not math.isfinite(value) or not (0.0 <= float(value) <= 10.0):
        raise ValueError("Поле 'baseScore' має бути скінченним числом від 0 до 10.")
    return value


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Validate NVD payload and return an internal CVE record or None.

    Internal record structure:
        - cve_id: str
        - description: str | None
        - vuln_status: str | None
        - cvss_version: str | None
        - score: int | float | None
        - score_source: str | None
        - vector: str | None
        - cvss_data: dict[str, Any] | None  (shallow copy for rule check)
    """
    if not isinstance(payload, dict):
        raise ValueError("Відповідь NVD має бути JSON-об'єктом.")
    if "vulnerabilities" not in payload or not isinstance(
        payload["vulnerabilities"], list
    ):
        raise ValueError("Відповідь має містити список 'vulnerabilities'.")

    vulnerabilities = payload["vulnerabilities"]
    if len(vulnerabilities) == 0:
        return None
    if len(vulnerabilities) > 1:
        raise ValueError("Очікувався нуль або один елемент у 'vulnerabilities'.")

    wrapper = vulnerabilities[0]
    if not isinstance(wrapper, dict) or not isinstance(wrapper.get("cve"), dict):
        raise ValueError("Елемент 'vulnerabilities' має містити словник 'cve'.")

    cve = wrapper["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("Ідентифікатор 'cve.id' не збігається із запитаним.")

    vuln_status = _require_optional_non_empty_str(cve, "vulnStatus")
    description = _extract_en_description(cve)

    record: dict[str, Any] = {
        "cve_id": cve_id,
        "description": description,
        "vuln_status": vuln_status,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "cvss_data": None,
    }

    if vuln_status is None or vuln_status == "Rejected":
        return record

    selected = _select_cvss_v31(cve)
    if selected is None:
        return record

    cvss_data = selected.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("Поле 'cvssData' має бути словником.")

    score = _validate_score(cvss_data.get("baseScore"))
    version = _require_optional_non_empty_str(cvss_data, "version")
    if version is not None and version != "3.1":
        raise ValueError("Поле 'cvssData.version' має дорівнювати '3.1'.")

    vector = _require_optional_non_empty_str(cvss_data, "vectorString")
    source = _require_optional_non_empty_str(selected, "source")

    record["cvss_version"] = version
    record["score"] = score
    record["score_source"] = source
    record["vector"] = vector
    record["cvss_data"] = dict(cvss_data)
    return record


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Apply the variant rule to an extracted record and return the report dict."""
    valid_variant = validate_variant(variant)
    rule = dict(RULES_BY_VARIANT[valid_variant])

    if record is None:
        return {
            "cve_id": cve_id,
            "variant": valid_variant,
            "description": None,
            "vuln_status": None,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule,
            "observed": None,
            "decision": "not_found",
        }

    vuln_status = record.get("vuln_status")
    description = record.get("description")
    score = record.get("score")
    cvss_data = record.get("cvss_data")

    if vuln_status == "Rejected":
        decision = "rejected"
        observed = None
        cvss_version = None
        score_out = None
        score_source = None
        vector = None
    elif vuln_status is None or score is None or cvss_data is None:
        decision = "insufficient_data"
        observed = None
        cvss_version = record.get("cvss_version")
        score_out = score
        score_source = record.get("score_source")
        vector = record.get("vector")
    else:
        field_name = rule["field"]
        cvss_version = record.get("cvss_version")
        score_out = score
        score_source = record.get("score_source")
        vector = record.get("vector")

        if field_name not in cvss_data:
            observed = None
            decision = "insufficient_data"
        else:
            raw_observed = cvss_data[field_name]
            allowed = ALLOWED_VALUES[field_name]
            if not isinstance(raw_observed, str) or raw_observed not in allowed:
                raise ValueError(f"Некоректне значення для поля '{field_name}'.")
            observed = raw_observed
            if score >= rule["threshold"] and observed == rule["expected"]:
                decision = "review"
            else:
                decision = "other"

    return {
        "cve_id": cve_id,
        "variant": valid_variant,
        "description": description,
        "vuln_status": vuln_status,
        "cvss_version": cvss_version,
        "score": score_out,
        "score_source": score_source,
        "vector": vector,
        "rule": rule,
        "observed": observed,
        "decision": decision,
    }
