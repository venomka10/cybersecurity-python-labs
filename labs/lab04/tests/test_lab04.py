"""Automated tests for Lab 04 (Variant 15: score >= 8.0 and attackComplexity == HIGH)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import analysis, api_client
from labs.lab04 import main as lab04_main

CVE_ID = "CVE-2099-10001"


@pytest.mark.parametrize(
    ("score", "complexity", "expected_decision"),
    [
        (7.9, "HIGH", "other"),
        (8.0, "HIGH", "review"),
        (8.1, "HIGH", "review"),
        (9.8, "LOW", "other"),
    ],
)
def test_variant_15_threshold_and_field(
    sample_payload: dict[str, Any],
    score: float,
    complexity: str,
    expected_decision: str,
) -> None:
    cvss_data = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][
        0
    ]["cvssData"]
    cvss_data["baseScore"] = score
    cvss_data["attackComplexity"] = complexity

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, 15)

    assert report["decision"] == expected_decision
    assert report["score"] == score
    assert report["observed"] == complexity
    assert report["rule"] == {
        "threshold": 8.0,
        "field": "attackComplexity",
        "expected": "HIGH",
    }


def test_not_found() -> None:
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    record = analysis.extract_record(payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, 15)

    assert record is None
    assert report["decision"] == "not_found"
    assert report["cve_id"] == CVE_ID
    assert report["variant"] == 15
    assert report["score"] is None
    assert report["observed"] is None
    assert report["vuln_status"] is None


def test_rejected_skips_metrics(sample_payload: dict[str, Any]) -> None:
    sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, 15)

    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_status_is_insufficient_data(sample_payload: dict[str, Any]) -> None:
    del sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"]
    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, 15)

    assert report["decision"] == "insufficient_data"
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_v31_metrics_is_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    del sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"]
    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, 15)

    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


def test_missing_variant_field_is_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    del sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]["attackComplexity"]
    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, 15)

    assert report["decision"] == "insufficient_data"
    assert report["observed"] is None


@pytest.mark.parametrize("bad_value", [None, "MEDIUM", 123])
def test_invalid_variant_field_raises(
    sample_payload: dict[str, Any], bad_value: Any
) -> None:
    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]["attackComplexity"] = bad_value
    record = analysis.extract_record(sample_payload, CVE_ID)
    with pytest.raises(ValueError):
        analysis.build_report(record, CVE_ID, 15)


@pytest.mark.parametrize(
    "bad_score", [True, "9.8", -0.1, 10.1, float("nan"), float("inf")]
)
def test_invalid_score_raises(sample_payload: dict[str, Any], bad_score: Any) -> None:
    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]["baseScore"] = bad_score
    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, CVE_ID)


def test_primary_metric_priority_over_secondary(
    sample_payload: dict[str, Any],
) -> None:
    primary = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    secondary = {
        "source": "secondary@example.org",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "attackComplexity": "HIGH",
            "baseScore": 8.5,
        },
    }
    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        secondary,
        primary,
    ]
    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, 15)

    assert report["score_source"] == "nvd@nist.gov"
    assert report["score"] == 9.8
    assert report["observed"] == "LOW"
    assert report["decision"] == "other"


def test_fallback_to_first_when_no_primary(sample_payload: dict[str, Any]) -> None:
    first = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    first["type"] = "Secondary"
    first["source"] = "first-secondary@example.org"
    first["cvssData"]["baseScore"] = 8.2
    first["cvssData"]["attackComplexity"] = "HIGH"

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, 15)

    assert report["score_source"] == "first-secondary@example.org"
    assert report["decision"] == "review"


def test_build_headers_without_and_with_key(monkeypatch: pytest.MonkeyPatch) -> None:
    assert api_client.build_headers() == {"Accept": "application/json"}

    monkeypatch.setenv("NVD_API_KEY", "   ")
    assert api_client.build_headers() == {"Accept": "application/json"}

    monkeypatch.setenv("NVD_API_KEY", "  fake-test-key  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-test-key",
    }


def test_fetch_uses_expected_request(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = payload

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response(CVE_ID) == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": CVE_ID},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    response = Mock(spec=requests.Response)
    response.status_code = 500
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "Internal Server Error", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    with pytest.raises(api_client.NvdClientError, match="500"):
        api_client.fetch_response(CVE_ID)


def test_fetch_timeout_and_bad_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(side_effect=requests.exceptions.Timeout("timeout")),
    )
    with pytest.raises(api_client.NvdClientError):
        api_client.fetch_response(CVE_ID)

    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.NvdClientError):
        api_client.fetch_response(CVE_ID)


def test_cli_local_input(
    tmp_path: Path,
    sample_payload: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(lab04_main, "VARIANT_NUMBER", 15)
    sample_file = tmp_path / "nvd.json"
    sample_file.write_text(json.dumps(sample_payload), encoding="utf-8")

    code = lab04_main.main(["--cve", CVE_ID, "--input", str(sample_file)])
    captured = capsys.readouterr()

    assert code == 0
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["cve_id"] == CVE_ID
    assert report["variant"] == 15
    assert report["decision"] == "other"


def test_cli_missing_and_invalid_json_files(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(lab04_main, "VARIANT_NUMBER", 15)

    missing_code = lab04_main.main(
        ["--cve", CVE_ID, "--input", str(tmp_path / "missing.json")]
    )
    assert missing_code == 1
    assert capsys.readouterr().err != ""

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{broken", encoding="utf-8")
    bad_code = lab04_main.main(["--cve", CVE_ID, "--input", str(bad_file)])
    assert bad_code == 1
    assert capsys.readouterr().err != ""


def test_cli_invalid_cve_and_variant(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lab04_main, "VARIANT_NUMBER", 15)
    assert lab04_main.main(["--cve", "cve-2021-1234"]) == 2
    assert capsys.readouterr().err != ""

    monkeypatch.setattr(lab04_main, "VARIANT_NUMBER", True)
    assert lab04_main.main(["--cve", CVE_ID]) == 2
    assert capsys.readouterr().err != ""
