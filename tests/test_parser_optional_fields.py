# Copyright (C) 2026
# SPDX-License-Identifier: MIT

"""Regression tests for fields that are optional in CSAF 2.0.

Valid advisories (for example from Red Hat and CERT-Bund) leave some of
these fields out, and the parser used to fail on them with a KeyError or
an IndexError.
"""
import copy
import json

import pytest

from csaf.parser import CSAFParser

_CSAF_DOC = {
    "document": {
        "category": "csaf_vex",
        "csaf_version": "2.0",
        "notes": [{"category": "summary", "text": "A note without a title"}],
        "publisher": {
            "category": "vendor",
            "name": "Organisation",
            "namespace": "https://psirt.example.com",
        },
        "title": "Advisory with optional fields left out",
        "tracking": {
            "current_release_date": "2024-01-01T00:00:00Z",
            "id": "TEST-0002",
            "initial_release_date": "2024-01-01T00:00:00Z",
            "status": "final",
            "version": "1",
        },
    },
    "product_tree": {
        "full_product_names": [
            {
                "name": "AVendor product_1 1.1",
                "product_id": "PID_0",
                "product_identification_helper": {
                    "cpe": "cpe:2.3:a:avendor:product_1:1.1:*:*:*:*:*:*:*"
                },
            },
            {
                "name": "AVendor product_2",
                "product_id": "PID_1",
                "product_identification_helper": {"cpe": "cpe:/a:avendor:product_2"},
            },
        ],
    },
    "vulnerabilities": [
        {
            "cve": "CVE-2025-0998",
            "flags": [
                {"label": "component_not_present", "group_ids": ["GROUP_0"]},
                {"label": "vulnerable_code_not_present", "product_ids": ["PID_1"]},
            ],
            "references": [{"summary": "Advisory", "url": "https://example.com/a"}],
            "product_status": {"known_affected": ["PID_0"]},
        }
    ],
}


def _parse(tmp_path, doc):
    path = tmp_path / "advisory.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    parser = CSAFParser()
    parser.parse_file(str(path))
    return parser


def test_optional_fields_are_not_required(tmp_path):
    parser = _parse(tmp_path, _CSAF_DOC)

    assert parser.get_metadata()["notes"][0]["title"] == ""
    assert len(parser.get_vulnerabilities()) == 1


def test_full_product_names_are_read(tmp_path):
    products = _parse(tmp_path, _CSAF_DOC).get_product()

    assert products["PID_0"]["product"] == "AVendor product_1 1.1"
    assert products["PID_0"]["version"] == "1.1"
    # A CPE without a version doesn't give a version
    assert products["PID_1"]["version"] is None


@pytest.mark.parametrize("section", ["product_tree", "vulnerabilities"])
def test_missing_top_level_sections(tmp_path, section):
    doc = copy.deepcopy(_CSAF_DOC)
    del doc[section]

    parser = _parse(tmp_path, doc)

    if section == "product_tree":
        assert parser.get_product() == {}
    else:
        assert parser.get_vulnerabilities() == []


def test_vulnerability_without_cve(tmp_path):
    doc = copy.deepcopy(_CSAF_DOC)
    del doc["vulnerabilities"][0]["cve"]

    assert len(_parse(tmp_path, doc).get_vulnerabilities()) == 1
