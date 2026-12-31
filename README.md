# Packstation scanner base

[![Test](https://github.com/packstation/scanner-base/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/packstation/scanner-base/actions/workflows/test.yml?query=branch%3Amain)
[![License](https://img.shields.io/github/license/packstation/scanner-base)](LICENSE)

Start here to connect your own scanner to [Packstation](https://github.com/packstation/packstation). A Packstation worker sends files to a small HTTP service, and the service returns the result of your scanner. This repository contains that service in Python and in Go.

```text
Packstation  <-- mTLS --  worker  -- HTTP -->  your scanner
```

The worker is part of the Packstation image, so you only build the scanner. It needs no certificate.

| Directory | You change | You keep |
|---|---|---|
| [python](python) | [scanner.py](python/scanner.py) | [packstation.py](python/packstation.py), without dependencies |
| [go](go) | [scanner.go](go/scanner.go) | [packstation.go](go/packstation.go), without dependencies |

For another language, implement [api/scanner.yaml](api/scanner.yaml). It is an OpenAPI file with two requests, and an optional one.

> [!WARNING]
> The examples only find the EICAR test file. Don't use them as a scanner.

## Write your scanner

1. **Copy one of the directories** and replace `Engine`. `version` returns the versions of your scanner, and `scan` scans a file. If your scanner doesn't look for malware, but for example for card numbers, also return your own test files in `tests`: one that it must find is enough. See [Your own test files](https://packstation.github.io/packstation/custom-scanners#your-own-test-files).

2. **Return one of five results:**

    | Result | Python | Go |
    |---|---|---|
    | The whole file was scanned, nothing found | `clean()` | `Clean()` |
    | Malware. Packstation deletes the file by default. | `malicious("Name")` | `Malicious("Name")` |
    | Not sure. The policy decides. | `suspicious("Name")` | `Suspicious("Name")` |
    | Not all of the file was scanned, for example because it is encrypted or too large | `unknown("Encrypted content")` | `Unknown("Encrypted content")` |
    | The scanner recognized the format and doesn't check it. Not for archives. | `unsupported("Windows installer")` | `Unsupported("Windows installer")` |

3. **Report errors.** Don't return a result if a scan fails:

    | Error | Python | Go |
    |---|---|---|
    | The scanner is loading or busy | `raise NotReady()` | `ErrNotReady` |
    | The scan reached a time limit of your scanner | `raise TimeLimit()` | `ErrTimeLimit` |
    | Anything else | any other exception | any other error |

4. **Build the image and start it:**

    ```bash
    podman build -t my-scanner -f python/Containerfile python
    podman run --rm --read-only --cap-drop all -p 127.0.0.1:8000:8000 my-scanner
    ```

    The service listens on port 8000, or on the port in `PORT`. It runs without root and can only write to `/tmp`.

5. **Check it** from another terminal. You need Python 3.11 or newer:

    ```bash
    python3 -m venv .venv
    .venv/bin/pip install -r test/requirements.txt
    .venv/bin/python test/check.py http://127.0.0.1:8000
    ```

    The check sends harmless test files. It doesn't measure how much malware your scanner finds.

The service has no password and no TLS. Run it in a private network that only the worker can reach.

To connect it to Packstation, see [Custom scanners](https://packstation.github.io/packstation/custom-scanners).

## The API file

`api/scanner.yaml` is a copy from the Packstation repository, and `api/ref` names the release that it is from. Don't edit it here. To update it, run `api/update.sh` with the tag of a release, for example `v0.1.0`. The tests fail if the copy is different, and a weekly test fails if the latest release of Packstation has another one.
