# Shellcode Analyzer

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Static Analysis](https://img.shields.io/badge/Analysis-Static%20Only-success.svg)](#security-guidance)

Shellcode Analyzer is a defensive Python tool for Blue Team triage and static payload inspection. It extracts possible byte sequences from raw samples, logs, text files, structured security exports, Windows event logs, directories, and archives.

The tool tests reversible encodings, ranks x86 and x64 disassembly candidates, extracts indicators, and produces human-readable or JSON reports without executing the supplied bytes.

> **Safety notice:** This tool performs static analysis only. Suspicious samples should still be handled inside an isolated analysis environment.

## Features

* Direct escaped hex, plain hex, Base64, raw files, standard input, and directory scanning
* LOG, TXT, CEF, LEEF, JSON, JSONL, NDJSON, CSV, TSV, XML, HTML, YAML, and common script exports
* ZIP, TAR, TGZ, GZIP, BZIP2, and XZ archive scanning
* Optional Windows EVTX parsing through `python-evtx`
* Extraction of escaped hex, byte arrays, decimal arrays, URL-encoded bytes, Base64, Base64URL, separated hex, contiguous hex, and hexdumps
* SHA-256 deduplication while preserving every source field, line, and archive-member location
* RAW, XOR, ADD, SUB, ROL, and ROR transform testing
* Automatic x86 and x64 scoring with possible entry-offset detection
* ASCII and UTF-16LE string extraction
* URL, domain, IPv4, IPv6, email, path, registry, named-pipe, PE, ELF, and ZIP indicator detection
* Suspicious Windows and Linux API keyword detection
* Annotated Capstone disassembly
* Human-readable and JSON reports
* Decoded binary export
* Static analysis only; supplied payloads are never executed

## Requirements

* Python 3.10 or newer
* Capstone Python bindings
* Optional: `python-evtx` for EVTX files

## Installation

```bash
git clone <your-repository-url>
cd <your-repository-directory>
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install capstone
```

Optional EVTX support:

```bash
python3 -m pip install python-evtx
```

Show all available options:

```bash
python3 shellcode_analyzer.py --help
```

## Quick Start

Analyze escaped hexadecimal:

```bash
python3 shellcode_analyzer.py '\x55\x8b\xec\x33\xc0\xc3'
```

Analyze plain hexadecimal:

```bash
python3 shellcode_analyzer.py 558bec33c0c3
```

Analyze Base64:

```bash
python3 shellcode_analyzer.py VYvsM8DD
```

Analyze raw bytes from standard input:

```bash
cat sample.bin | python3 shellcode_analyzer.py --stdin
```

## Analyze Files and Security Exports

The `--file` option automatically handles raw binaries, common text and structured exports, archives, EVTX files, and directories.

Analyze a raw binary:

```bash
python3 shellcode_analyzer.py --file sample.bin
```

Analyze a log or text file:

```bash
python3 shellcode_analyzer.py --file security.log
python3 shellcode_analyzer.py --file investigation.txt
```

Analyze structured exports:

```bash
python3 shellcode_analyzer.py --file alerts.json
python3 shellcode_analyzer.py --file alerts.csv
python3 shellcode_analyzer.py --file sandbox_report.xml
python3 shellcode_analyzer.py --file siem_events.cef
```

Analyze an EVTX file:

```bash
python3 shellcode_analyzer.py --file Microsoft-Windows-Sysmon.evtx
```

Analyze an archive:

```bash
python3 shellcode_analyzer.py --file incident_bundle.zip
```

Scan a directory recursively:

```bash
python3 shellcode_analyzer.py --file ./security_exports
```

Disable recursive scanning:

```bash
python3 shellcode_analyzer.py --file ./security_exports --no-recursive
```

## Reporting and Output

Generate a JSON report:

```bash
python3 shellcode_analyzer.py --file alerts.json --json > shellcode_report.json
```

Save the highest-ranked decoded payload:

```bash
python3 shellcode_analyzer.py --file security.log --write-decoded decoded_payload.bin
```

Save every accepted decoded finding:

```bash
python3 shellcode_analyzer.py --file ./security_exports --output-dir decoded_artifacts
```

The report includes:

* Source file and source location
* Original and decoded SHA-256 hashes
* Encoding or transform
* Candidate architecture
* Confidence score
* Entropy
* Extracted strings
* Suspicious keywords
* Network and host indicators
* Annotated disassembly

## Analysis Controls

Force an architecture:

```bash
python3 shellcode_analyzer.py --file sample.bin --arch x86
python3 shellcode_analyzer.py --file sample.bin --arch x64
```

Keep more ranked candidates:

```bash
python3 shellcode_analyzer.py --file sample.bin --top 15
```

Change the disassembly base address:

```bash
python3 shellcode_analyzer.py --file sample.bin --base-address 0x400000
```

Limit printed instructions:

```bash
python3 shellcode_analyzer.py --file sample.bin --max-instructions 50
```

Use a stricter artifact threshold to reduce false positives:

```bash
python3 shellcode_analyzer.py --file ./security_exports --min-score 70
```

Use a lower threshold for deeper manual review:

```bash
python3 shellcode_analyzer.py --file ./security_exports --min-score 0
```

Analyze more extracted payloads:

```bash
python3 shellcode_analyzer.py --file alerts.json --max-artifact-payloads 100
```

Increase the per-file or archive-member size limit:

```bash
python3 shellcode_analyzer.py --file incident_bundle.zip --max-file-bytes 52428800
```

## Recognized Payload Representations

```text
\xfc\x48\x83\xe4\xf0
0xfc, 0x48, 0x83, 0xe4, 0xf0
252, 72, 131, 228, 240
[252, 72, 131, 228, 240]
%FC%48%83%E4%F0
fc 48 83 e4 f0
fc4883e4f0
/EmD5PA=
```

The extractor avoids treating routine MD5, SHA-1, SHA-256, and SHA-512 fields as payloads unless the surrounding field strongly identifies the value as payload data.

## How It Works

1. **Ingest** a direct value, file, security export, archive, EVTX file, or directory.
2. **Extract** candidate byte sequences from fields, lines, arrays, and hexdumps.
3. **Deduplicate** identical payloads by SHA-256 while preserving every occurrence.
4. **Transform** candidates using RAW, XOR, ADD, SUB, ROL, and ROR.
5. **Disassemble** and score x86 and x64 interpretations.
6. **Enrich** findings with strings, API names, paths, network indicators, and embedded signatures.
7. **Report** ranked results in terminal or JSON format.

## Example Workflow

Scan a directory of exported alerts:

```bash
python3 shellcode_analyzer.py --file ./exports --min-score 60 --output-dir decoded_findings
```

Create a JSON report:

```bash
python3 shellcode_analyzer.py --file ./exports --min-score 60 --json > analysis_report.json
```

Review the highest-ranked findings manually with a reverse-engineering tool such as Ghidra, IDA, Binary Ninja, or Cutter.

## Security Guidance

* Use an isolated virtual machine or malware-analysis environment.
* Preserve the original evidence before analysis.
* Calculate hashes before and after processing.
* Do not assume a high score proves maliciousness.
* Do not assume a low score proves safety.
* Review decoded outputs manually before opening them in another tool.
* Avoid uploading private logs, customer data, credentials, or active malware to public repositories.
* Treat archives and decoded binaries as potentially hostile.
* Do not execute extracted payloads on production systems.

## Limitations

* Detection is heuristic and may produce false positives or false negatives.
* Analysis currently focuses on x86 and x64 code.
* The tool does not emulate or execute instructions.
* Custom rolling, multi-byte, polymorphic, or environment-dependent encoders may require additional decoder modules.
* Password-protected archives are not supported.
* Proprietary or encrypted vendor formats must first be exported to JSON, JSONL, CSV, XML, TXT, CEF, LEEF, EVTX, or another supported format.
* File and archive limits are intentionally enforced to reduce memory exhaustion and decompression-bomb risk.
* A valid disassembly does not automatically mean that the bytes are executable shellcode.

## Exit Codes

| Code | Meaning                                                         |
| ---: | --------------------------------------------------------------- |
|  `0` | Analysis completed successfully and produced an accepted result |
|  `1` | Artifact scan completed but no payload met the threshold        |
|  `2` | Invalid input or configuration                                  |
|  `3` | Failed to write decoded output                                  |

## Development

Check the script for syntax errors:

```bash
python3 -m py_compile shellcode_analyzer.py
```

Run a direct-input test:

```bash
python3 shellcode_analyzer.py 558bec33c0c3
```

Run a security-export test:

```bash
python3 shellcode_analyzer.py --file test_exports --min-score 0 --json > test_report.json
```

## Contributing

Contributions are welcome.

Useful contribution areas include:

* ARM, ARM64, MIPS, and RISC-V support
* Additional safe security-export parsers
* More decoder families
* Confidence-score calibration
* YARA rule export
* STIX, SARIF, and Sigma-compatible reporting
* Unit and integration tests
* Sanitized sample fixtures
* Performance improvements
* Documentation improvements

Before submitting a pull request:

1. Create a separate branch.
2. Keep changes focused.
3. Add or update tests.
4. Run the syntax and functional checks.
5. Explain the security impact of the change.

## Responsible Use

This project is intended for authorized defensive security work, incident response, malware triage, research, and education.

Users are responsible for:

* Obtaining proper authorization
* Following applicable laws and organizational policies
* Protecting sensitive evidence
* Using isolated analysis environments
* Avoiding unauthorized deployment or execution of malicious code

## License

This project is licensed under the MIT License.

See the [`LICENSE`](LICENSE) file for the complete license text.

```text
MIT License

Copyright (c) 2026 0r1ng

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT, OR OTHERWISE, ARISING FROM,
OUT OF, OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Disclaimer

This project is provided for defensive and educational purposes. The maintainers are not responsible for misuse, damage, data loss, or unauthorized activity involving this software.
