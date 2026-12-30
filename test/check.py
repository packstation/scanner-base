#!/usr/bin/env python3
"""Checks a running scanner against api/scanner.yaml: check.py http://127.0.0.1:8000

It sends the same kinds of files as a Packstation worker before the first real one. They are harmless. If the scanner has its
own test files, it sends those, and the scanner may return any result for the EICAR test file.
"""

import base64
import datetime
import http.client
import io
import json
import random
import secrets
import socket
import struct
import sys
import urllib.parse
import zipfile
from pathlib import Path

import jsonschema
import yaml

CONTRACT = yaml.safe_load((Path(__file__).parent.parent / "api" / "scanner.yaml").read_text())
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
WORDS = "apple bridge cloud door evening flower garden hill island jacket kitchen lake morning north orange paper".split()
LARGE = 101 << 20  # zeros in front of the last file
ALL = {"CLEAN", "MALICIOUS", "SUSPICIOUS", "UNKNOWN", "UNSUPPORTED"}
FOUND = {"MALICIOUS", "SUSPICIOUS"}
NOT_CLEAN = {"MALICIOUS", "SUSPICIOUS", "UNKNOWN"}  # UNSUPPORTED is not for archives


def follows(name, body):
    """Checks an object against its schema. null in an optional field is the same as leaving it out."""
    if not isinstance(body, dict):
        raise ValueError(f"the response must be a JSON object, but it is {json.dumps(body)[:200]}")
    body = {key: value for key, value in body.items() if value is not None}
    schema = {"$ref": f"#/components/schemas/{name}", "components": CONTRACT["components"]}
    jsonschema.Draft202012Validator(schema).validate(body)
    return body


def request(address, method, path, body=None, size=0):
    connection = http.client.HTTPConnection(address.hostname, address.port or 80, timeout=300)
    headers = {"Connection": "close"}
    if method == "POST":
        headers |= {"Content-Type": "application/octet-stream", "Content-Length": str(size)}
    connection.request(method, path, body=body, headers=headers)
    response = connection.getresponse()
    data = response.read()
    if response.status == 404:
        raise LookupError("status 404")
    if response.status != 200:
        raise ValueError(f"status {response.status}: {data[:200]!r}")
    return json.loads(data)


def rules(result, size):
    """The rules between the fields, which a schema can't express."""
    verdict, count = result["verdict"], result["bytes"]
    findings = result.get("findings", [])
    gaps = result.get("coverage_gaps", [])
    if count > size or (count < size and verdict != "MALICIOUS" and not gaps):
        raise ValueError(f"bytes is {count}, but the file has {size}")
    if verdict == "MALICIOUS" and not any(f["type"] == "malware" for f in findings):
        raise ValueError("MALICIOUS needs a finding of the type malware")
    if verdict == "SUSPICIOUS" and not findings:
        raise ValueError("SUSPICIOUS needs a finding")
    if verdict in ("CLEAN", "UNKNOWN", "UNSUPPORTED") and findings:
        raise ValueError(f"{verdict} can't have a finding")
    if verdict in ("UNKNOWN", "UNSUPPORTED") and not gaps or verdict == "CLEAN" and gaps:
        raise ValueError(f"{verdict} with {len(gaps)} coverage gaps")


def zipped(content, encrypted=False):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED if encrypted else zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(secrets.token_hex(8), content)
    data = bytearray(out.getvalue())
    if encrypted:  # the flag in both headers. Nobody knows the password: the content is random.
        data[6] |= 1
        data[data.rindex(b"PK\x01\x02") + 8] |= 1
    return bytes(data)


def large(end):
    for _ in range(LARGE >> 20):
        yield bytes(1 << 20)
    yield end


def main():
    if sys.version_info < (3, 11):
        sys.exit("check.py needs Python 3.11 or newer")
    address = urllib.parse.urlsplit(sys.argv[1])
    failed = 0

    def step(name, check):
        nonlocal failed
        try:
            print(f"ok    {name}: {check()}")
        except (ValueError, LookupError, OSError, http.client.HTTPException, jsonschema.ValidationError) as error:
            failed += 1
            print(f"FAIL  {name}: {getattr(error, 'message', None) or error}")

    def scan(content, size, expected):
        size = len(content) if size is None else size
        try:
            result = follows("Result", request(address, "POST", "/v1/scan", content, size))
        except (ValueError, OSError, http.client.HTTPException) as error:
            if expected is None:
                return error  # the worker accepts this too
            raise
        rules(result, size)
        if expected is not None and result["verdict"] not in expected:
            raise ValueError(f"the verdict is {result['verdict']}, expected {' or '.join(sorted(expected))}")
        return result["verdict"]

    def own_tests():
        """The scanner's own test files. Only 404 means that it has none."""
        try:
            tests = follows("Tests", request(address, "GET", "/v1/tests"))["tests"]
        except LookupError:
            return []
        for test in tests:
            test["content"] = base64.b64decode(test["content"], validate=True)
        if not any(test["verdict"] in FOUND for test in tests):
            raise ValueError("at least one test file must be SUSPICIOUS or MALICIOUS")
        return tests

    def files(own):
        """Name, content, size and expected verdicts."""
        if own:
            found = next(test for test in own if test["verdict"] in FOUND)
            yield "the EICAR test file, any result", EICAR, None, None
            yield f"a ZIP file with {found['name']}", zipped(found["content"]), None, NOT_CLEAN
            yield "a text", " ".join(random.choices(WORDS, k=8)).encode(), None, {"CLEAN"}
            for test in own:
                yield test["name"], test["content"], None, {test["verdict"]}
        else:
            virus = zipped(EICAR)
            yield "a text", f"A text without malware, {secrets.token_hex(8)}\n".encode(), None, {"CLEAN"}
            yield "the EICAR test file", EICAR, None, {"MALICIOUS"}
            yield "a ZIP file with the EICAR test file", virus, None, NOT_CLEAN
            yield "a file of 101 MB with a ZIP file at the end", large(virus), LARGE + len(virus), NOT_CLEAN
        yield "an encrypted ZIP file", zipped(secrets.token_bytes(64), encrypted=True), None, {"UNKNOWN", "SUSPICIOUS"}
        yield "an empty file", b"", None, ALL - {"MALICIOUS"}

    def version():
        body = follows("Version", request(address, "GET", "/v1/version"))
        if "signature_time" in body and datetime.datetime.fromisoformat(body["signature_time"]).tzinfo is None:
            raise ValueError("signature_time has no time zone")
        return body["engine_version"]

    def unknown_address():
        try:
            request(address, "GET", "/v1/not-found")
        except LookupError:
            return "404"
        raise ValueError("the status must be 404, but it is 200")

    def interrupted():
        with socket.create_connection((address.hostname, address.port or 80), timeout=10) as connection:
            connection.sendall(b"POST /v1/scan HTTP/1.1\r\nHost: scanner\r\nContent-Length: 10000000\r\n\r\n" + bytes(1000))
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # ends at once
        return version()

    step("the version", version)
    step("an unknown address", unknown_address)
    own = None

    def list_own():
        nonlocal own
        own = own_tests()
        return len(own) or "none"

    step("its own test files", list_own)
    if own is not None:
        for name, content, size, expected in files(own):
            step(name, lambda: scan(content, size, expected))
    step("the version after an interrupted upload", interrupted)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
