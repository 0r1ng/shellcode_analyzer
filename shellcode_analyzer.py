#!/usr/bin/env python3
"""
Static shellcode decoder and triage helper.

The program never executes the supplied bytes. It only performs:
- input normalization
- reversible byte-transform testing
- x86/x64 disassembly scoring
- string, keyword, and IOC extraction
- annotated Capstone disassembly

Examples:
    python shellcode_analyzer.py '\x55\x8b\xec\x33\xc0\xc3'
    python shellcode_analyzer.py 558bec33c0c3
    python shellcode_analyzer.py --file sample.bin
    cat sample.bin | python shellcode_analyzer.py --stdin
"""

from __future__ import annotations

import argparse
import base64
import binascii
import ipaddress
import json
import math
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

try:
    from capstone import (
        Cs,
        CsError,
        CS_ARCH_X86,
        CS_GRP_CALL,
        CS_GRP_INT,
        CS_GRP_JUMP,
        CS_GRP_RET,
        CS_MODE_32,
        CS_MODE_64,
    )
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
except ImportError as exc:
    raise SystemExit(
        "Capstone is required. Install it with: python3 -m pip install capstone"
    ) from exc


@dataclass
class TransformSpec:
    """A reversible byte transform to test."""

    name: str
    key: Optional[int] = None
    aliases: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        if self.key is None:
            return self.name
        return f"{self.name}:0x{self.key:02x}"


@dataclass
class Candidate:
    """A ranked decoding candidate."""

    transform: str
    key: Optional[int]
    aliases: list[str]
    architecture: str
    mode: int
    entry_offset: int
    score: float
    coverage: float
    instruction_count: int
    reasons: list[str]
    decoded: bytes = field(repr=False)

    @property
    def transform_label(self) -> str:
        if self.key is None:
            return self.transform
        return f"{self.transform}(0x{self.key:02x})"

    def to_dict(self, include_hex: bool = False) -> dict[str, Any]:
        result: dict[str, Any] = {
            "transform": self.transform,
            "key": self.key,
            "aliases": self.aliases,
            "architecture": self.architecture,
            "entry_offset": self.entry_offset,
            "score": round(self.score, 2),
            "coverage": round(self.coverage, 4),
            "instruction_count": self.instruction_count,
            "reasons": self.reasons,
            "decoded_length": len(self.decoded),
        }
        if include_hex:
            result["decoded_hex"] = self.decoded.hex()
        return result


class ShellcodeDecoder:
    """Decode and statically inspect possible x86/x64 shellcode."""

    KEYWORDS = (
        "CreateProcessA",
        "CreateProcessW",
        "LoadLibraryA",
        "LoadLibraryW",
        "GetProcAddress",
        "VirtualAlloc",
        "VirtualAllocEx",
        "VirtualProtect",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "NtAllocateVirtualMemory",
        "NtProtectVirtualMemory",
        "NtWriteVirtualMemory",
        "WinExec",
        "ShellExecuteA",
        "ShellExecuteW",
        "URLDownloadToFileA",
        "InternetOpenA",
        "InternetOpenUrlA",
        "HttpOpenRequestA",
        "WSAStartup",
        "WSASocketA",
        "connect",
        "recv",
        "send",
        "cmd.exe",
        "powershell.exe",
        "powershell",
        "rundll32.exe",
        "regsvr32.exe",
        "mshta.exe",
        "/bin/sh",
        "/bin/bash",
        "mprotect",
        "execve",
        "dlopen",
        "dlsym",
    )

    COMMON_PREFIXES = (
        b"\x55\x8b\xec",              # x86 function prologue
        b"\x55\x89\xe5",              # x86 GCC-style prologue
        b"\x60\x31\xc0",              # pushad; xor eax,eax
        b"\xfc\x31\xc0",              # cld; xor eax,eax
        b"\xfc\x48\x83\xe4\xf0",      # common x64 alignment sequence
        b"\x48\x83\xec",              # sub rsp, imm8
        b"\x48\x31\xc0",              # xor rax,rax
        b"\x31\xc0",                   # xor eax,eax
    )

    PRIVILEGED_OR_UNUSUAL = {
        "hlt",
        "cli",
        "sti",
        "in",
        "out",
        "insb",
        "insd",
        "insw",
        "outsb",
        "outsd",
        "outsw",
        "ud2",
        "icebp",
        "invd",
        "wbinvd",
    }

    USEFUL_MNEMONICS = {
        "call",
        "jmp",
        "push",
        "pop",
        "xor",
        "sub",
        "add",
        "lea",
        "mov",
        "movabs",
        "cmp",
        "test",
        "and",
        "or",
        "shl",
        "shr",
        "rol",
        "ror",
        "lodsb",
        "stosb",
        "rep",
        "syscall",
        "sysenter",
        "int",
        "ret",
    }

    def __init__(
        self,
        shellcode: str | bytes | bytearray,
        *,
        base_address: int = 0x1000,
        max_analysis_bytes: int = 4096,
        max_entry_scan: int = 8,
        strict_escaped_hex: bool = True,
    ) -> None:
        if base_address < 0:
            raise ValueError("base_address cannot be negative")
        if max_analysis_bytes < 64:
            raise ValueError("max_analysis_bytes must be at least 64")
        if max_entry_scan < 0:
            raise ValueError("max_entry_scan cannot be negative")

        self.base_address = base_address
        self.max_analysis_bytes = max_analysis_bytes
        self.max_entry_scan = max_entry_scan
        self.strict_escaped_hex = strict_escaped_hex
        self.warnings: list[str] = []
        self.input_format = "unknown"
        self.shellcode = self._normalize_shellcode(shellcode)

        if not self.shellcode:
            raise ValueError("The normalized shellcode is empty")

        self.decoded: Optional[bytes] = None
        self.best_candidate: Optional[Candidate] = None
        self.candidates: list[Candidate] = []

    # ------------------------------------------------------------------
    # Input normalization
    # ------------------------------------------------------------------

    def _normalize_shellcode(self, shellcode: str | bytes | bytearray) -> bytes:
        if isinstance(shellcode, bytearray):
            self.input_format = "raw-bytes"
            return bytes(shellcode)

        if isinstance(shellcode, bytes):
            self.input_format = "raw-bytes"
            return shellcode

        if not isinstance(shellcode, str):
            raise TypeError("shellcode must be str, bytes, or bytearray")

        text = shellcode.strip()
        if not text:
            raise ValueError("Input is empty")

        if "..." in text or "…" in text:
            raise ValueError(
                "The input contains an ellipsis, so it appears truncated. "
                "Provide the complete byte sequence."
            )

        # C/Python-style escaped bytes: \x90\x90\xcc
        if "\\x" in text:
            bad_escape = re.search(r"\\x(?![0-9a-fA-F]{2})", text)
            if bad_escape:
                raise ValueError(
                    f"Malformed \\x escape near character {bad_escape.start()}"
                )

            matches = re.findall(r"\\x([0-9a-fA-F]{2})", text)
            if not matches:
                raise ValueError("No valid escaped hexadecimal bytes were found")

            if self.strict_escaped_hex:
                # Remove common source-code wrappers and verify that no obvious
                # byte-like token was silently skipped.
                remainder = re.sub(r"\\x[0-9a-fA-F]{2}", "", text)
                if re.search(r"\\x|0x[0-9a-fA-F]|[0-9a-fA-F]{3,}", remainder):
                    self.warnings.append(
                        "Non-escaped hexadecimal-looking content was ignored "
                        "around the \\x byte sequence."
                    )

            self.input_format = "escaped-hex"
            return bytes.fromhex("".join(matches))

        # Comma/space-separated C-style bytes: 0x90, 0x90, 0xcc
        if re.search(r"\b0x", text, flags=re.IGNORECASE):
            malformed = re.search(r"\b0x(?![0-9a-fA-F]{2}\b)", text, flags=re.IGNORECASE)
            if malformed:
                raise ValueError(
                    f"Malformed 0xNN byte near character {malformed.start()}"
                )

            matches = re.findall(r"\b0x([0-9a-fA-F]{2})\b", text, flags=re.IGNORECASE)
            if matches:
                self.input_format = "c-byte-list"
                return bytes.fromhex("".join(matches))

        # Plain hexadecimal, allowing common separators.
        compact_hex = re.sub(r"[\s,:;_-]+", "", text)
        if re.fullmatch(r"[0-9a-fA-F]+", compact_hex):
            if len(compact_hex) % 2:
                raise ValueError("Hex input must contain an even number of digits")
            self.input_format = "hex"
            return bytes.fromhex(compact_hex)

        # Strict Base64. Padding is repaired only when the alphabet is valid.
        # Base64 and ordinary words are ambiguous, so require a plausible
        # Base64 length and either explicit Base64 syntax or binary-looking
        # decoded content.
        compact_b64 = re.sub(r"\s+", "", text)
        if (
            len(compact_b64) >= 8
            and len(compact_b64) % 4 != 1
            and re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", compact_b64)
        ):
            padded = compact_b64 + "=" * (-len(compact_b64) % 4)
            try:
                decoded = base64.b64decode(padded, validate=True)
                explicit_b64 = any(character in compact_b64 for character in "+/=")
                binary_like = self._printable_ratio(decoded) < 0.85
                if decoded and (explicit_b64 or binary_like):
                    self.input_format = "base64"
                    return decoded
            except (binascii.Error, ValueError):
                pass

        # Preserve arbitrary text as bytes. This is useful for recognizing that
        # a supplied sample is data rather than executable code.
        self.input_format = "text"
        return text.encode("utf-8")

    # ------------------------------------------------------------------
    # Reversible byte transforms
    # ------------------------------------------------------------------

    @staticmethod
    def _rol8(value: int, shift: int) -> int:
        shift &= 7
        if shift == 0:
            return value & 0xFF
        return ((value << shift) | (value >> (8 - shift))) & 0xFF

    @staticmethod
    def _ror8(value: int, shift: int) -> int:
        shift &= 7
        if shift == 0:
            return value & 0xFF
        return ((value >> shift) | (value << (8 - shift))) & 0xFF

    def _apply_transform(
        self,
        data: bytes,
        name: str,
        key: Optional[int],
    ) -> bytes:
        if name == "raw":
            return data
        if key is None:
            raise ValueError(f"Transform {name!r} requires a key")
        if name == "xor":
            return bytes(byte ^ key for byte in data)
        if name == "sub":
            # Decode data that was encoded with: encoded = original + key
            return bytes((byte - key) & 0xFF for byte in data)
        if name == "add":
            # Decode data that was encoded with: encoded = original - key
            return bytes((byte + key) & 0xFF for byte in data)
        if name == "ror":
            return bytes(self._ror8(byte, key) for byte in data)
        if name == "rol":
            return bytes(self._rol8(byte, key) for byte in data)
        raise ValueError(f"Unsupported transform: {name}")

    @staticmethod
    def _all_transform_specs() -> Iterable[TransformSpec]:
        yield TransformSpec("raw")

        for key in range(1, 256):
            yield TransformSpec("xor", key)

        for key in range(1, 256):
            yield TransformSpec("sub", key)

        for key in range(1, 256):
            yield TransformSpec("add", key)

        for shift in range(1, 8):
            yield TransformSpec("ror", shift)

        for shift in range(1, 8):
            yield TransformSpec("rol", shift)

    def _unique_transform_specs(self, sample: bytes) -> list[TransformSpec]:
        """
        Deduplicate transforms that produce identical bytes.

        ADD and SUB searches cover the same byte space with complementary keys.
        Keeping aliases prevents redundant disassembly while preserving that
        useful interpretation in the report.
        """
        unique: dict[bytes, TransformSpec] = {}

        for spec in self._all_transform_specs():
            transformed = self._apply_transform(sample, spec.name, spec.key)
            existing = unique.get(transformed)
            if existing is None:
                unique[transformed] = spec
            else:
                existing.aliases.append(spec.label)

        return list(unique.values())

    # ------------------------------------------------------------------
    # Candidate scoring
    # ------------------------------------------------------------------

    @staticmethod
    def _printable_ratio(data: bytes) -> float:
        if not data:
            return 0.0
        printable = sum(byte in (9, 10, 13) or 32 <= byte <= 126 for byte in data)
        return printable / len(data)

    @staticmethod
    def _zero_ratio(data: bytes) -> float:
        if not data:
            return 0.0
        return data.count(0) / len(data)

    @staticmethod
    def _entropy_of(data: bytes) -> float:
        if not data:
            return 0.0

        counts = [0] * 256
        for byte in data:
            counts[byte] += 1

        entropy_value = 0.0
        length = len(data)
        for count in counts:
            if count:
                probability = count / length
                entropy_value -= probability * math.log2(probability)
        return entropy_value

    def entropy(self, decoded: bool = False) -> float:
        data = self.decoded if decoded and self.decoded is not None else self.shellcode
        return self._entropy_of(data)

    def _keyword_count(self, data: bytes) -> int:
        lowered = data.lower()
        count = 0
        for keyword in self.KEYWORDS:
            ascii_pattern = keyword.encode("ascii", errors="ignore").lower()
            utf16_pattern = keyword.encode("utf-16le").lower()
            if ascii_pattern in lowered or utf16_pattern in lowered:
                count += 1
        return count

    def _lightweight_ioc_count(self, data: bytes) -> int:
        count = 0
        count += len(re.findall(br"https?://[^\x00\s\"'<>]{4,}", data, flags=re.IGNORECASE))
        count += len(re.findall(br"(?:\d{1,3}\.){3}\d{1,3}", data))
        count += len(re.findall(br"[A-Za-z]:\\[^\x00\r\n]{3,}", data))
        count += len(re.findall(br"(?:HKLM|HKCU|HKCR|HKU|HKCC)\\[^\x00\r\n]{3,}", data, flags=re.IGNORECASE))
        return min(count, 10)

    def _score_mode(
        self,
        data: bytes,
        architecture: str,
        mode: int,
        transform_name: str,
    ) -> tuple[float, float, int, int, list[str]]:
        best_result: tuple[float, float, int, int, list[str]] = (
            float("-inf"),
            0.0,
            0,
            0,
            [],
        )

        maximum_offset = min(self.max_entry_scan, max(0, len(data) - 1))

        for entry_offset in range(maximum_offset + 1):
            stream = data[entry_offset:]
            if len(stream) < 4:
                continue

            md = Cs(CS_ARCH_X86, mode)
            instructions = list(md.disasm_lite(stream, self.base_address + entry_offset))
            if not instructions:
                continue

            covered = sum(size for _address, size, _mnemonic, _op_str in instructions)
            coverage = min(covered / len(stream), 1.0)
            instruction_count = len(instructions)

            mnemonics = [mnemonic.lower() for _, _, mnemonic, _ in instructions]
            unusual_count = sum(
                mnemonic in self.PRIVILEGED_OR_UNUSUAL for mnemonic in mnemonics
            )
            useful_count = sum(mnemonic in self.USEFUL_MNEMONICS for mnemonic in mnemonics)
            control_flow_count = sum(
                mnemonic.startswith(("call", "jmp", "ret", "loop", "j"))
                for mnemonic in mnemonics
            )
            syscall_count = sum(
                mnemonic in {"syscall", "sysenter"}
                or (mnemonic == "int" and "0x80" in op_str.lower())
                for _, _, mnemonic, op_str in instructions
            )
            zeroing_count = sum(
                mnemonic in {"xor", "sub"}
                and len([part.strip() for part in op_str.split(",")]) == 2
                and len(set(part.strip() for part in op_str.split(","))) == 1
                for _, _, mnemonic, op_str in instructions
            )

            keyword_count = self._keyword_count(stream)
            ioc_count = self._lightweight_ioc_count(stream)
            printable_ratio = self._printable_ratio(stream)
            zero_ratio = self._zero_ratio(stream)
            entropy_value = self._entropy_of(stream)

            score = coverage * 48.0
            score += min(instruction_count, 80) * 0.16
            score += min(useful_count, 24) * 0.55
            score += min(control_flow_count, 10) * 0.8
            score += min(zeroing_count, 5) * 1.5
            score += min(syscall_count, 4) * 4.0
            score += min(keyword_count, 8) * 4.0
            score += min(ioc_count, 5) * 1.5

            reasons: list[str] = []

            if any(stream.startswith(prefix) for prefix in self.COMMON_PREFIXES):
                score += 8.0
                reasons.append("recognized code-like prefix")

            if coverage >= 0.90:
                reasons.append(f"{coverage:.0%} linear disassembly coverage")
            elif coverage >= 0.70:
                reasons.append(f"{coverage:.0%} linear disassembly coverage")

            if useful_count:
                reasons.append(f"{useful_count} common code instructions")
            if control_flow_count:
                reasons.append(f"{control_flow_count} control-flow instructions")
            if zeroing_count:
                reasons.append(f"{zeroing_count} register-zeroing patterns")
            if syscall_count:
                reasons.append(f"{syscall_count} syscall/interrupt patterns")
            if keyword_count:
                reasons.append(f"{keyword_count} API or command keywords")
            if ioc_count:
                reasons.append(f"{ioc_count} possible IOCs")

            if unusual_count:
                penalty = min(unusual_count * 3.0, 18.0)
                score -= penalty
                reasons.append(f"penalty: {unusual_count} privileged/unusual instructions")

            if printable_ratio > 0.90 and keyword_count == 0 and ioc_count == 0:
                score -= 14.0
                reasons.append("penalty: mostly printable text")

            if zero_ratio > 0.55:
                score -= 8.0
                reasons.append("penalty: excessive null bytes")

            if entropy_value < 1.0 and len(stream) >= 16:
                score -= 10.0
                reasons.append("penalty: extremely low entropy")
            elif 3.0 <= entropy_value <= 7.7:
                score += 2.0

            # Prefer simpler explanations when scores are otherwise close.
            transform_penalty = {
                "raw": 0.0,
                "xor": 1.5,
                "sub": 2.0,
                "add": 2.0,
                "ror": 2.5,
                "rol": 2.5,
            }.get(transform_name, 2.0)
            score -= transform_penalty

            # A non-zero entry offset can be valid, but should not beat a clean
            # entry point without stronger evidence.
            score -= entry_offset * 0.35

            result = (
                max(score, 0.0),
                coverage,
                instruction_count,
                entry_offset,
                reasons,
            )
            if result[0] > best_result[0]:
                best_result = result

        if best_result[0] == float("-inf"):
            return 0.0, 0.0, 0, 0, ["no valid instruction stream"]

        return best_result

    def analyze(
        self,
        *,
        top_n: int = 10,
        architecture: str = "auto",
    ) -> list[Candidate]:
        if top_n < 1:
            raise ValueError("top_n must be at least 1")
        if architecture not in {"auto", "x86", "x64"}:
            raise ValueError("architecture must be auto, x86, or x64")

        sample = self.shellcode[: self.max_analysis_bytes]
        specs = self._unique_transform_specs(sample)

        mode_options: list[tuple[str, int]]
        if architecture == "x86":
            mode_options = [("x86", CS_MODE_32)]
        elif architecture == "x64":
            mode_options = [("x64", CS_MODE_64)]
        else:
            mode_options = [("x86", CS_MODE_32), ("x64", CS_MODE_64)]

        ranked: list[Candidate] = []

        for spec in specs:
            transformed_sample = self._apply_transform(sample, spec.name, spec.key)
            best_mode_result: Optional[tuple[str, int, float, float, int, int, list[str]]] = None

            for arch_name, mode in mode_options:
                score, coverage, count, entry_offset, reasons = self._score_mode(
                    transformed_sample,
                    arch_name,
                    mode,
                    spec.name,
                )
                current = (
                    arch_name,
                    mode,
                    score,
                    coverage,
                    count,
                    entry_offset,
                    reasons,
                )
                if best_mode_result is None or score > best_mode_result[2]:
                    best_mode_result = current

            if best_mode_result is None:
                continue

            arch_name, mode, score, coverage, count, entry_offset, reasons = best_mode_result
            # Keep only the transformed scoring sample here. Regenerating
            # full output only for the final top candidates prevents hundreds
            # of full-size payload copies from being retained in memory.
            ranked.append(
                Candidate(
                    transform=spec.name,
                    key=spec.key,
                    aliases=list(spec.aliases),
                    architecture=arch_name,
                    mode=mode,
                    entry_offset=entry_offset,
                    score=score,
                    coverage=coverage,
                    instruction_count=count,
                    reasons=reasons,
                    decoded=transformed_sample,
                )
            )

        ranked.sort(
            key=lambda candidate: (
                candidate.score,
                candidate.coverage,
                candidate.instruction_count,
                candidate.transform == "raw",
            ),
            reverse=True,
        )

        self.candidates = ranked[:top_n]
        if not self.candidates:
            raise ValueError("No decoding candidates could be analyzed")

        for candidate in self.candidates:
            candidate.decoded = self._apply_transform(
                self.shellcode,
                candidate.transform,
                candidate.key,
            )

        self.best_candidate = self.candidates[0]
        self.decoded = self.best_candidate.decoded
        return self.candidates

    def confidence(self) -> str:
        if not self.candidates:
            self.analyze()

        best = self.candidates[0].score
        second = self.candidates[1].score if len(self.candidates) > 1 else 0.0
        gap = best - second

        if best >= 75 and gap >= 8:
            return "high"
        if best >= 55 and gap >= 3:
            return "medium"
        return "low"

    # Compatibility helpers with the older interface.
    def detect_encoding(self) -> str:
        if not self.candidates:
            self.analyze()
        assert self.best_candidate is not None

        if self.input_format == "base64" and self.best_candidate.transform == "raw":
            return "base64"
        return self.best_candidate.transform

    def decode(self) -> bytes:
        if self.decoded is None:
            self.analyze()
        assert self.decoded is not None
        return self.decoded

    # ------------------------------------------------------------------
    # Strings, keywords, and IOCs
    # ------------------------------------------------------------------

    def _active_data(self, data: Optional[bytes] = None) -> bytes:
        if data is not None:
            return data
        if self.decoded is None:
            self.analyze()
        assert self.decoded is not None
        return self.decoded

    def extract_ascii_strings(
        self,
        min_len: int = 4,
        data: Optional[bytes] = None,
    ) -> list[dict[str, Any]]:
        if min_len < 1:
            raise ValueError("min_len must be at least 1")

        active = self._active_data(data)
        pattern = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}")
        return [
            {
                "offset": match.start(),
                "encoding": "ascii",
                "value": match.group().decode("ascii", errors="replace"),
                "byte_length": len(match.group()),
            }
            for match in pattern.finditer(active)
        ]

    def extract_utf16le_strings(
        self,
        min_len: int = 4,
        data: Optional[bytes] = None,
    ) -> list[dict[str, Any]]:
        if min_len < 1:
            raise ValueError("min_len must be at least 1")

        active = self._active_data(data)
        pattern = re.compile(
            rb"(?:[\x20-\x7e]\x00){" + str(min_len).encode() + rb",}"
        )

        results = []
        for match in pattern.finditer(active):
            results.append(
                {
                    "offset": match.start(),
                    "encoding": "utf-16le",
                    "value": match.group().decode("utf-16le", errors="replace"),
                    "byte_length": len(match.group()),
                }
            )
        return results

    def extract_strings(
        self,
        min_len: int = 4,
        data: Optional[bytes] = None,
    ) -> list[dict[str, Any]]:
        results = self.extract_ascii_strings(min_len=min_len, data=data)
        results.extend(self.extract_utf16le_strings(min_len=min_len, data=data))
        results.sort(key=lambda item: (item["offset"], item["encoding"]))
        return results

    # Backward-compatible method name.
    def _extract_strings_with_positions(self, min_len: int = 4) -> list[tuple[int, str]]:
        return [
            (item["offset"], item["value"])
            for item in self.extract_strings(min_len=min_len)
        ]

    def detect_keywords(
        self,
        data: Optional[bytes] = None,
    ) -> list[dict[str, Any]]:
        active = self._active_data(data)
        lowered = active.lower()
        found: list[dict[str, Any]] = []

        for keyword in self.KEYWORDS:
            representations = (
                (keyword.encode("ascii", errors="ignore").lower(), "ascii"),
                (keyword.encode("utf-16le").lower(), "utf-16le"),
            )

            for pattern, encoding in representations:
                start = 0
                while pattern:
                    position = lowered.find(pattern, start)
                    if position == -1:
                        break
                    found.append(
                        {
                            "keyword": keyword,
                            "offset": position,
                            "encoding": encoding,
                        }
                    )
                    start = position + 1

        found.sort(key=lambda item: (item["offset"], item["keyword"]))
        return found

    @staticmethod
    def _valid_domain(candidate: str) -> bool:
        if len(candidate) > 253 or "." not in candidate:
            return False

        labels = candidate.rstrip(".").split(".")
        if not labels or len(labels[-1]) < 2:
            return False

        for label in labels:
            if not 1 <= len(label) <= 63:
                return False
            if label.startswith("-") or label.endswith("-"):
                return False
            if not re.fullmatch(r"[A-Za-z0-9-]+", label):
                return False
        return True

    def find_iocs(
        self,
        data: Optional[bytes] = None,
        *,
        include_packed_private_ips: bool = True,
    ) -> list[dict[str, Any]]:
        active = self._active_data(data)
        results: list[dict[str, Any]] = []
        seen: set[tuple[str, int, str]] = set()

        def add(ioc_type: str, offset: int, value: str, encoding: str = "ascii") -> None:
            key = (ioc_type, offset, value)
            if key not in seen:
                seen.add(key)
                results.append(
                    {
                        "type": ioc_type,
                        "offset": offset,
                        "value": value,
                        "encoding": encoding,
                    }
                )

        # URLs
        url_pattern = re.compile(
            br"(?:https?|ftp)://[^\x00\s\"'<>]{3,}",
            flags=re.IGNORECASE,
        )
        for match in url_pattern.finditer(active):
            value = match.group().decode("ascii", errors="replace").rstrip(".,);]")
            add("url", match.start(), value)

        # ASCII IPv4
        ipv4_pattern = re.compile(br"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
        for match in ipv4_pattern.finditer(active):
            value = match.group().decode("ascii")
            try:
                parsed = ipaddress.ip_address(value)
            except ValueError:
                continue
            add("ipv4", match.start(), str(parsed))

        # ASCII IPv6 candidates. Keep the regex broad, then validate.
        ipv6_pattern = re.compile(br"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
        for match in ipv6_pattern.finditer(active):
            value = match.group().decode("ascii")
            try:
                parsed = ipaddress.ip_address(value)
            except ValueError:
                continue
            if isinstance(parsed, ipaddress.IPv6Address):
                add("ipv6", match.start(), str(parsed))

        # Packed RFC1918, loopback, and link-local IPv4 only. Treating every
        # four bytes as a generic IP creates excessive false positives.
        if include_packed_private_ips:
            for offset in range(0, max(0, len(active) - 3)):
                chunk = active[offset : offset + 4]
                if len(chunk) != 4:
                    continue
                first, second, _third, _fourth = chunk
                is_selected_range = (
                    first == 10
                    or first == 127
                    or (first == 172 and 16 <= second <= 31)
                    or (first == 192 and second == 168)
                    or (first == 169 and second == 254)
                )
                if is_selected_range:
                    add("packed-ipv4", offset, str(ipaddress.IPv4Address(chunk)), "binary")

        # Email addresses
        email_pattern = re.compile(
            br"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}"
        )
        for match in email_pattern.finditer(active):
            add("email", match.start(), match.group().decode("ascii"))

        # Domains
        domain_pattern = re.compile(
            br"(?<![A-Za-z0-9-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![A-Za-z0-9-])"
        )
        for match in domain_pattern.finditer(active):
            value = match.group().decode("ascii")
            if self._valid_domain(value):
                add("domain", match.start(), value.lower())

        # Windows paths
        windows_path_pattern = re.compile(
            br"[A-Za-z]:\\(?:[^\x00\r\n\\/:*?\"<>|]+\\)*[^\x00\r\n\\/:*?\"<>|]*"
        )
        for match in windows_path_pattern.finditer(active):
            value = match.group().decode("ascii", errors="replace")
            if len(value) >= 4:
                add("windows-path", match.start(), value)

        # Unix paths
        unix_path_pattern = re.compile(
            br"/(?:bin|sbin|usr|etc|tmp|var|home|opt|dev|proc)/[^\x00\r\n\s\"']*"
        )
        for match in unix_path_pattern.finditer(active):
            add("unix-path", match.start(), match.group().decode("ascii", errors="replace"))

        # Registry paths
        registry_pattern = re.compile(
            br"(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\x00\r\n]{3,}",
            flags=re.IGNORECASE,
        )
        for match in registry_pattern.finditer(active):
            add("registry", match.start(), match.group().decode("ascii", errors="replace"))

        # Named pipes
        pipe_pattern = re.compile(
            br"(?:\\\\\.\\pipe\\|\\\\[^\\\x00]+\\pipe\\)[^\x00\r\n\\]{1,128}",
            flags=re.IGNORECASE,
        )
        for match in pipe_pattern.finditer(active):
            add("named-pipe", match.start(), match.group().decode("ascii", errors="replace"))

        # Executable/container signatures found inside the decoded bytes.
        signatures = {
            b"MZ": "pe-header",
            b"\x7fELF": "elf-header",
            b"PK\x03\x04": "zip-header",
        }
        for signature, signature_name in signatures.items():
            start = 0
            while True:
                position = active.find(signature, start)
                if position == -1:
                    break
                add("embedded-signature", position, signature_name, "binary")
                start = position + 1

        results.sort(key=lambda item: (item["offset"], item["type"], item["value"]))
        return results

    # Backward-compatible method name.
    def _find_ip_addresses_with_positions(self) -> list[tuple[int, str]]:
        return [
            (item["offset"], item["value"])
            for item in self.find_iocs()
            if item["type"] in {"ipv4", "ipv6", "packed-ipv4"}
        ]

    # ------------------------------------------------------------------
    # Annotated disassembly
    # ------------------------------------------------------------------

    @staticmethod
    def _ranges_overlap(start_a: int, end_a: int, start_b: int, end_b: int) -> bool:
        return start_a < end_b and start_b < end_a

    @staticmethod
    def _indicator_at_offset(
        offset: int,
        strings: list[dict[str, Any]],
        iocs: list[dict[str, Any]],
    ) -> list[str]:
        annotations: list[str] = []

        for item in strings:
            start = item["offset"]
            end = start + item["byte_length"]
            if start <= offset < end:
                annotations.append(f"STRING[{item['encoding']}]: {item['value']!r}")

        for item in iocs:
            # Most ASCII IOC lengths are the text length. Binary IPs are four bytes.
            length = 4 if item["type"] == "packed-ipv4" else max(1, len(item["value"]))
            if item["offset"] <= offset < item["offset"] + length:
                annotations.append(f"IOC[{item['type']}]: {item['value']}")

        return annotations

    def enhanced_disassemble(
        self,
        *,
        candidate: Optional[Candidate] = None,
        max_instructions: Optional[int] = None,
    ) -> list[str]:
        if candidate is None:
            if self.best_candidate is None:
                self.analyze()
            candidate = self.best_candidate

        assert candidate is not None
        data = candidate.decoded
        entry_offset = candidate.entry_offset
        start_address = self.base_address + entry_offset

        strings = self.extract_strings(data=data)
        iocs = self.find_iocs(data=data)

        md = Cs(CS_ARCH_X86, candidate.mode)
        md.detail = True

        lines: list[str] = []
        try:
            for index, instruction in enumerate(md.disasm(data[entry_offset:], start_address)):
                if max_instructions is not None and index >= max_instructions:
                    break

                relative_start = instruction.address - self.base_address
                relative_end = relative_start + instruction.size
                annotations: list[str] = []

                # Inline overlap, useful when execution falls through into data.
                for item in strings:
                    item_start = item["offset"]
                    item_end = item_start + item["byte_length"]
                    if self._ranges_overlap(
                        relative_start,
                        relative_end,
                        item_start,
                        item_end,
                    ):
                        annotations.append(
                            f"INLINE_STRING[{item['encoding']}]: {item['value']!r}"
                        )

                for item in iocs:
                    item_length = 4 if item["type"] == "packed-ipv4" else max(1, len(item["value"]))
                    if self._ranges_overlap(
                        relative_start,
                        relative_end,
                        item["offset"],
                        item["offset"] + item_length,
                    ):
                        annotations.append(f"INLINE_IOC[{item['type']}]: {item['value']}")

                # Resolve immediate and memory references into the decoded buffer.
                referenced_offsets: set[int] = set()
                for operand in instruction.operands:
                    target_address: Optional[int] = None

                    if operand.type == X86_OP_IMM:
                        target_address = operand.imm
                    elif operand.type == X86_OP_MEM:
                        if operand.mem.base == X86_REG_RIP:
                            target_address = instruction.address + instruction.size + operand.mem.disp
                        elif operand.mem.base == 0 and operand.mem.index == 0:
                            target_address = operand.mem.disp

                    if target_address is None:
                        continue

                    target_offset = target_address - self.base_address
                    if 0 <= target_offset < len(data):
                        referenced_offsets.add(target_offset)

                for target_offset in sorted(referenced_offsets):
                    annotations.append(f"REF: +0x{target_offset:x}")
                    annotations.extend(
                        self._indicator_at_offset(target_offset, strings, iocs)
                    )

                # Behavior-oriented instruction tags.
                if instruction.group(CS_GRP_CALL):
                    annotations.append("CALL")
                if instruction.group(CS_GRP_JUMP):
                    annotations.append("BRANCH")
                if instruction.group(CS_GRP_RET):
                    annotations.append("RETURN")
                if instruction.group(CS_GRP_INT):
                    annotations.append("INTERRUPT")
                if instruction.mnemonic in {"syscall", "sysenter"}:
                    annotations.append("SYSCALL")
                if instruction.mnemonic in self.PRIVILEGED_OR_UNUSUAL:
                    annotations.append("UNUSUAL/PRIVILEGED")

                byte_text = instruction.bytes.hex(" ")
                annotation_text = ""
                if annotations:
                    annotation_text = " ; " + " | ".join(dict.fromkeys(annotations))

                lines.append(
                    f"0x{instruction.address:08x}  "
                    f"{byte_text:<24} "
                    f"{instruction.mnemonic:<10} "
                    f"{instruction.op_str}{annotation_text}"
                )
        except CsError as exc:
            lines.append(f"Capstone error: {exc}")

        return lines

    # ------------------------------------------------------------------
    # Reporting
    # ------------------------------------------------------------------

    def report(self, *, max_instructions: int = 100) -> dict[str, Any]:
        if not self.candidates:
            self.analyze()

        assert self.best_candidate is not None
        assert self.decoded is not None

        return {
            "input": {
                "format": self.input_format,
                "length": len(self.shellcode),
                "entropy": round(self.entropy(decoded=False), 4),
                "warnings": self.warnings,
            },
            "best_candidate": self.best_candidate.to_dict(include_hex=False),
            "confidence": self.confidence(),
            "decoded": {
                "length": len(self.decoded),
                "entropy": round(self.entropy(decoded=True), 4),
            },
            "ranked_candidates": [candidate.to_dict() for candidate in self.candidates],
            "keywords": self.detect_keywords(),
            "iocs": self.find_iocs(),
            "strings": self.extract_strings(),
            "disassembly": self.enhanced_disassemble(max_instructions=max_instructions),
        }


# ----------------------------------------------------------------------
# Command-line interface
# ----------------------------------------------------------------------


def parse_integer(value: str) -> int:
    try:
        return int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Invalid integer {value!r}; use decimal or 0x-prefixed hexadecimal"
        ) from exc


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Statically decode and triage possible x86/x64 shellcode.",
    )

    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "shellcode",
        nargs="?",
        help="Escaped hex, plain hex, Base64, or text input",
    )
    source.add_argument(
        "--file",
        type=Path,
        help="Read raw bytes from a file",
    )
    source.add_argument(
        "--stdin",
        action="store_true",
        help="Read raw bytes from standard input",
    )

    parser.add_argument(
        "--arch",
        choices=("auto", "x86", "x64"),
        default="auto",
        help="Architecture to score; default: auto",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=8,
        help="Number of ranked candidates to keep; default: 8",
    )
    parser.add_argument(
        "--base-address",
        type=parse_integer,
        default=0x1000,
        help="Disassembly base address; default: 0x1000",
    )
    parser.add_argument(
        "--max-analysis-bytes",
        type=int,
        default=4096,
        help="Maximum bytes used while scoring candidates; default: 4096",
    )
    parser.add_argument(
        "--max-instructions",
        type=int,
        default=100,
        help="Maximum disassembly instructions to print; default: 100",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the full report as JSON",
    )
    parser.add_argument(
        "--write-decoded",
        type=Path,
        help="Write the highest-ranked decoded bytes to this file",
    )
    return parser


def load_cli_input(args: argparse.Namespace) -> str | bytes:
    if args.file is not None:
        try:
            return args.file.read_bytes()
        except OSError as exc:
            raise SystemExit(f"Could not read {args.file}: {exc}") from exc

    if args.stdin:
        return sys.stdin.buffer.read()

    assert args.shellcode is not None
    return args.shellcode


def print_human_report(decoder: ShellcodeDecoder, max_instructions: int) -> None:
    assert decoder.best_candidate is not None
    best = decoder.best_candidate

    print("=== Input ===")
    print(f"Format:           {decoder.input_format}")
    print(f"Length:           {len(decoder.shellcode)} bytes")
    print(f"Input entropy:    {decoder.entropy(decoded=False):.2f} bits/byte")
    for warning in decoder.warnings:
        print(f"Warning:          {warning}")

    print("\n=== Best Candidate ===")
    print(f"Transform:        {best.transform_label}")
    if best.aliases:
        print(f"Equivalent forms: {', '.join(best.aliases[:8])}")
    print(f"Architecture:     {best.architecture}")
    print(f"Entry offset:     0x{best.entry_offset:x}")
    print(f"Score:            {best.score:.2f}")
    print(f"Confidence:       {decoder.confidence()}")
    print(f"Coverage:         {best.coverage:.1%}")
    print(f"Instructions:     {best.instruction_count}")
    print(f"Decoded entropy:  {decoder.entropy(decoded=True):.2f} bits/byte")
    if decoder.input_format == "base64" and best.transform == "raw":
        print("Input layer:      Base64 decoded before transform analysis")
    if best.reasons:
        print("Reasons:")
        for reason in best.reasons:
            print(f"  - {reason}")

    print("\n=== Ranked Candidates ===")
    for index, candidate in enumerate(decoder.candidates, start=1):
        key_text = "-" if candidate.key is None else f"0x{candidate.key:02x}"
        print(
            f"{index:>2}. {candidate.transform:<4} "
            f"key={key_text:<4} "
            f"arch={candidate.architecture:<3} "
            f"entry=0x{candidate.entry_offset:x} "
            f"score={candidate.score:6.2f} "
            f"coverage={candidate.coverage:6.1%}"
        )

    print("\n=== Keyword Matches ===")
    keywords = decoder.detect_keywords()
    if keywords:
        for item in keywords:
            address = decoder.base_address + item["offset"]
            print(
                f"0x{address:08x}: {item['keyword']} "
                f"({item['encoding']})"
            )
    else:
        print("None")

    print("\n=== IOCs ===")
    iocs = decoder.find_iocs()
    if iocs:
        for item in iocs:
            address = decoder.base_address + item["offset"]
            print(
                f"0x{address:08x}: [{item['type']}] "
                f"{item['value']} ({item['encoding']})"
            )
    else:
        print("None")

    print("\n=== Extracted Strings ===")
    strings = decoder.extract_strings()
    if strings:
        for item in strings:
            address = decoder.base_address + item["offset"]
            print(
                f"0x{address:08x}: [{item['encoding']}] "
                f"{item['value']!r}"
            )
    else:
        print("None")

    print("\n=== Annotated Disassembly ===")
    disassembly = decoder.enhanced_disassemble(max_instructions=max_instructions)
    if disassembly:
        for line in disassembly:
            print(line)
    else:
        print("No instructions decoded")


def main() -> int:
    parser = build_argument_parser()
    args = parser.parse_args()

    if args.top < 1:
        parser.error("--top must be at least 1")
    if args.max_analysis_bytes < 64:
        parser.error("--max-analysis-bytes must be at least 64")
    if args.max_instructions < 1:
        parser.error("--max-instructions must be at least 1")

    raw_input = load_cli_input(args)

    try:
        decoder = ShellcodeDecoder(
            raw_input,
            base_address=args.base_address,
            max_analysis_bytes=args.max_analysis_bytes,
        )
        decoder.analyze(top_n=args.top, architecture=args.arch)
    except (ValueError, TypeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.write_decoded is not None:
        assert decoder.decoded is not None
        try:
            args.write_decoded.write_bytes(decoder.decoded)
        except OSError as exc:
            print(f"Could not write {args.write_decoded}: {exc}", file=sys.stderr)
            return 3

    if args.json:
        print(json.dumps(decoder.report(max_instructions=args.max_instructions), indent=2))
    else:
        print_human_report(decoder, max_instructions=args.max_instructions)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
