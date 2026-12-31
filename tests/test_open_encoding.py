# Copyright (C) 2026
# SPDX-License-Identifier: MIT

"""Regression tests for open() without encoding= on CSAF read paths.

Raw UTF-8 input is parsed while builtins.open() is patched to default to
cp1252 (as on Windows / PYTHONUTF8=0). Without encoding="utf-8", open()
decodes the raw UTF-8 bytes as cp1252, silently corrupting non-ASCII text
(mojibake) instead of raising. With encoding="utf-8" (or "utf-8-sig" for
CSV inputs that may carry a BOM) the text round-trips exactly. Patching
builtins.open makes this fail without the fix on any OS, regardless of
PYTHONUTF8.
"""
import csv
import json
import sys
from unittest import mock

from csaf.analyser import CSAFAnalyser
from csaf.parser import CSAFParser

COMMENT = "\u00e9 \u0915"


def _write_raw_utf8(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def _write_json(tmp_path, name, doc):
    path = tmp_path / name
    path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return str(path)


def _write_csv(tmp_path, name, rows, sig=False):
    path = tmp_path / name
    encoding = "utf-8-sig" if sig else "utf-8"
    with open(path, "w", encoding=encoding, newline="") as f:
        writer = csv.writer(f)
        for row in rows:
            writer.writerow(row)
    return str(path)


_real_open = open


def _cp1252_open(file, mode="r", *args, **kwargs):
    if "b" not in mode:
        kwargs.setdefault("encoding", "cp1252")
    return _real_open(file, mode, *args, **kwargs)


def _force_cp1252():
    return mock.patch("builtins.open", _cp1252_open)


_CSAF_DOC = {
    "document": {
        "category": "csaf_vex",
        "csaf_version": "2.0",
        "notes": [
            {"category": "summary", "title": "Technical summary", "text": COMMENT}
        ],
        "publisher": {
            "category": "vendor",
            "name": "Organisation",
            "namespace": "https://psirt.example.com",
        },
        "title": "Product backdoor identified",
        "tracking": {
            "current_release_date": "2022-12-09T15-58-39Z",
            "generator": {
                "date": "2022-12-09T15-58-39Z",
                "engine": {"name": "csaf-tool", "version": "0.1.0"},
            },
            "id": "CSAF-Document-20221209155839",
            "initial_release_date": "2022-12-09T15-58-39Z",
            "revision_history": [
                {
                    "date": "2022-12-09T15-58-39Z",
                    "number": "1",
                    "summary": "Initial version",
                }
            ],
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
            "cve": "CVE-2020-1234",
            "notes": [
                {
                    "category": "description",
                    "title": "CVE description",
                    "text": "This is a simple description",
                }
            ],
            "product_status": {
                "known_affected": ["PID_0"]
            },
            "remediations": [
                {
                    "category": "vendor_fix",
                    "details": "Customers upgrade to latest version",
                    "product_ids": ["PID_0"]
                }
            ]
        }
    ],
}


def test_csaf_parser_raw_utf8_notes_roundtrips(tmp_path):
    """CSAF notes text with non-ASCII must round-trip exactly via CSAFParser."""
    filename = _write_json(tmp_path, "csaf.json", _CSAF_DOC)
    parser = CSAFParser()
    with _force_cp1252():
        parser.parse_file(filename)
    assert parser.metadata["notes"][0]["text"] == COMMENT


def test_csaf_analyser_raw_utf8_notes_roundtrips(tmp_path):
    """CSAF notes text with non-ASCII must round-trip exactly via CSAFAnalyser."""
    filename = _write_json(tmp_path, "csaf.json", _CSAF_DOC)
    with _force_cp1252():
        # Constructing under cp1252 exercises the fixed open() path in __init__.
        analyser = CSAFAnalyser(filename)
    assert analyser.data["document"]["notes"][0]["text"] == COMMENT


def test_cli_raw_utf8_csv_generate_roundtrips(tmp_path, monkeypatch):
    """CLI generate mode must preserve non-ASCII CSV comments in output."""
    product_csv = _write_csv(
        tmp_path,
        "product.csv",
        [["product", "vendor", "release"], ["product_1", "AVendor", "1.1"]],
    )
    vuln_csv = _write_csv(
        tmp_path,
        "vulnerability.csv",
        [
            ["product", "release", "id", "description", "status", "comment"],
            ["product_1", "1.1", "CVE-2020-1234", "desc", "vendor_fix", COMMENT],
        ],
    )
    output = tmp_path / "out.json"

    argv = [
        "csaf-tool",
        "--generate",
        "--product",
        product_csv,
        "--vulnerabilities",
        vuln_csv,
        "--output-file",
        str(output),
    ]
    with mock.patch.object(sys, "argv", argv), _force_cp1252():
        from csaf.cli import main

        main()

    written = json.loads(output.read_text(encoding="utf-8"))
    vuln = written["vulnerabilities"][0]
    assert vuln["threats"][0]["details"] == COMMENT


def test_cli_utf8_sig_csv_bom_roundtrips(tmp_path, monkeypatch):
    """CLI generate mode must read a UTF-8 CSV with BOM via utf-8-sig."""
    product_csv = _write_csv(
        tmp_path,
        "product.csv",
        [["product", "vendor", "release"], ["product_1", "AVendor", "1.1"]],
    )
    # UTF-8 with BOM (byte order mark) at the start of the file.
    vuln_path = tmp_path / "vulnerability.csv"
    body = (
        "product,release,id,description,status,comment\r\n"
        "product_1,1.1,CVE-2020-1234,desc,vendor_fix," + COMMENT + "\r\n"
    )
    vuln_path.write_text("\ufeff" + body, encoding="utf-8")
    output = tmp_path / "out.json"

    argv = [
        "csaf-tool",
        "--generate",
        "--product",
        product_csv,
        "--vulnerabilities",
        str(vuln_path),
        "--output-file",
        str(output),
    ]
    with mock.patch.object(sys, "argv", argv), _force_cp1252():
        from csaf.cli import main

        main()

    written = json.loads(output.read_text(encoding="utf-8"))
    vuln = written["vulnerabilities"][0]
    assert vuln["threats"][0]["details"] == COMMENT
