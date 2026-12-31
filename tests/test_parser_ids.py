# Copyright (C) 2026
# SPDX-License-Identifier: MIT

"""Regression test for vulnerabilities that carry an ``ids`` list.

Each entry in ``ids`` has its own ``system_name`` and ``text``. The parser
used to read ``text`` from the vulnerability itself, which has no such
field, so any advisory with ``ids`` (common in Red Hat CSAF files) failed
with ``KeyError: 'text'``.
"""
import json

from csaf.parser import CSAFParser

_CSAF_DOC = {
    "document": {
        "category": "csaf_vex",
        "csaf_version": "2.0",
        "publisher": {
            "category": "vendor",
            "name": "Organisation",
            "namespace": "https://psirt.example.com",
        },
        "title": "Advisory with vulnerability ids",
        "tracking": {
            "current_release_date": "2024-01-01T00:00:00Z",
            "id": "TEST-0001",
            "initial_release_date": "2024-01-01T00:00:00Z",
            "status": "final",
            "version": "1",
        },
    },
    "product_tree": {
        "branches": [
            {
                "name": "AVendor",
                "category": "vendor",
                "branches": [
                    {
                        "name": "product_1",
                        "category": "product_name",
                        "branches": [
                            {
                                "name": "1.1",
                                "category": "product_version",
                                "product": {
                                    "name": "AVendor product_1 1.1",
                                    "product_id": "PID_0",
                                },
                            }
                        ],
                    }
                ],
            }
        ]
    },
    "vulnerabilities": [
        {
            "cve": "CVE-2001-0060",
            "ids": [{"system_name": "Red Hat Bugzilla ID", "text": "1616579"}],
            "product_status": {"known_affected": ["PID_0"]},
        }
    ],
}


def test_vulnerability_ids_are_parsed(tmp_path):
    path = tmp_path / "advisory.json"
    path.write_text(json.dumps(_CSAF_DOC), encoding="utf-8")

    parser = CSAFParser()
    parser.parse_file(str(path))

    vulnerabilities = parser.get_vulnerabilities()
    assert len(vulnerabilities) == 1
    assert vulnerabilities[0]["system_name"] == "1616579"
