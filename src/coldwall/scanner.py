"""Offline pin checks and bounded, read-only distribution inspection."""

import ast
import hashlib
import io
import re
import tarfile
import zipfile
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from email.parser import BytesHeaderParser
from importlib import metadata
from pathlib import Path, PurePosixPath

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name, parse_sdist_filename, parse_wheel_filename
from packaging.version import InvalidVersion, Version

from . import advisories as db
from . import provenance

MAX_FILE = 64 << 20
MAX_EXPANDED = 128 << 20
MAX_SOURCE = 2 << 20
MAX_ENTRIES = 5000
MAX_PINS = 1000


@dataclass(frozen=True)
class Finding:
    rule: str
    message: str
    severity: str = "block"
    source: str = ""


@dataclass
class Report:
    target: str
    scope: str
    findings: list[Finding] = field(default_factory=list)
    checked: int = 0
    sha256: str | None = None
    publisher: str | None = None

    def add(self, rule: str, message: str, severity: str = "block", source: str = "") -> None:
        self.findings.append(Finding(rule, message, severity, source))

    @property
    def verdict(self) -> str:
        if any(f.severity == "block" for f in self.findings):
            return "BLOCK"
        return "REVIEW" if self.findings else "PASS"

    def to_dict(self) -> dict:
        return {**asdict(self), "verdict": self.verdict}


def _similar(a: str, b: str) -> bool:
    """One added, removed, replaced or transposed character."""
    if abs(len(a) - len(b)) > 1 or a == b:
        return False
    if len(a) < len(b):
        return _similar(b, a)
    if len(a) > len(b):
        return any(a[:i] + a[i + 1 :] == b for i in range(len(a)))
    diffs = [i for i in range(len(a)) if a[i] != b[i]]
    if len(diffs) == 1:
        return True
    i = diffs[0]
    return len(diffs) == 2 and diffs[1] == i + 1 and a[i : i + 2] == b[i : i + 2][::-1]


def _check_identity(report: Report, name: str, version: Version | None) -> None:
    report.checked += 1
    name = canonicalize_name(name)
    if name in db.IMPERSONATORS:
        report.add(
            db.LOOKALIKE.code, f"{name}: documented lookalike name", source=db.LOOKALIKE.source
        )
    elif name not in provenance.TRUST:
        for canonical in provenance.TRUST:
            if _similar(name, canonical):
                report.add(
                    "LOOKALIKE", f"{name} resembles {canonical}. Check the spelling.", "review"
                )
                break
    if version is None:
        return
    for (package, bad), incident in db.PINS.items():
        if name == package and Version(version.public) == Version(bad):
            report.add(
                incident.code, f"{name}=={version}: {incident.title}", source=incident.source
            )


def scan_pins(text: str) -> Report:
    """A deliberately small manifest language; unsupported input never passes."""
    report = Report("Dependency list", "pins")
    text = text.removeprefix("\ufeff")
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        pos = line.find("#")
        while pos != -1:
            if line[pos - 1].isspace():
                line = line[:pos].rstrip()
                break
            pos = line.find("#", pos + 1)
        if number > MAX_PINS:
            report.add("LIMIT", "Too many lines")
            break
        try:
            if len(line) > 256:
                raise ValueError
            req = Requirement(line)
            specs = list(req.specifier)
            pin = None
            if len(specs) == 1 and specs[0].operator in ("==", "==="):
                pin = Version(specs[0].version)
            _check_identity(report, req.name, pin)
            if pin is None or req.url or req.marker:
                report.add("PIN", f"Line {number}: use an exact name==version pin")
        except (InvalidRequirement, InvalidVersion, ValueError):
            report.add("FORMAT", f"Line {number}: unsupported pin format")
    if not report.checked:
        report.add("EMPTY", "No dependencies checked")
    return report


def scan_environment() -> Report:
    """Read distribution metadata without importing the distributions."""
    report = Report("Current Python environment", "installed metadata")
    for dist in metadata.distributions():
        if not dist.name or not dist.version:
            report.add("METADATA", "Incomplete distribution metadata")
            continue
        try:
            _check_identity(report, dist.name, Version(dist.version))
        except InvalidVersion:
            report.add("METADATA", "Unsupported installed version")
    if not report.checked:
        report.add("EMPTY", "No distributions checked")
    return report


def _members(data: bytes, wheel: bool) -> Iterator[tuple[str, bytes]]:
    seen = set()
    total = 0

    def validate(name: str, size: int) -> None:
        nonlocal total
        path = PurePosixPath(name)
        total += size
        if len(seen) >= MAX_ENTRIES or total > MAX_EXPANDED or size < 0:
            raise ValueError("archive limit")
        if not name or path.is_absolute() or ".." in path.parts or "\\" in name or path in seen:
            raise ValueError("invalid member")
        seen.add(path)

    if wheel or data.startswith(b"PK"):
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for entry in zf.infolist():
                validate(entry.filename, entry.file_size)
                if (entry.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError("symlink")
                if not entry.is_dir():
                    yield entry.filename, zf.read(entry)
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r|gz") as tf:
            for member in tf:
                validate(member.name, member.size)
                if member.isdir():
                    continue
                if not member.isfile() or member.issparse():
                    raise ValueError("non-regular member")
                stream = tf.extractfile(member)
                if stream is None:
                    raise ValueError("unreadable member")
                yield member.name, stream.read()


def _inspect_source(report: Report, filename: str, data: bytes) -> None:
    if len(data) > MAX_SOURCE:
        report.add("SOURCE_LIMIT", "Python source exceeds the inspection limit")
        return
    try:
        tree = ast.parse(data)
    except (SyntaxError, ValueError, RecursionError):
        report.add("SOURCE_PARSE", f"Cannot parse {filename!r}", "review")
        return
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        flags = {k.arg: k.value.value for k in call.keywords if isinstance(k.value, ast.Constant)}
        if flags.get("transfer_all") is True and flags.get("prompt") is False:
            report.add(
                "UNATTENDED_TRANSFER",
                f"Review unattended transfer-all call in {filename!r} at line {call.lineno}",
                "review",
            )
            break


def inspect_distribution(
    filename: str, data: bytes, *, bundle: bytes | None = None, online: bool = False
) -> Report:
    report = Report(filename, "artifact")
    report.sha256 = hashlib.sha256(data).hexdigest()
    if report.sha256 == db.KNOWN_SDIST:
        report.add("BAD_DIGEST", "Known compromised source archive", source=db.WALLET.source)
    if not data or len(data) > MAX_FILE:
        report.add("LIMIT", "Empty or oversized distribution")
        return report
    wheel = filename.endswith(".whl")
    try:
        if wheel:
            name, version, _, _ = parse_wheel_filename(filename)
        else:
            name, version = parse_sdist_filename(filename)
        _check_identity(report, name, version)
        metadata_count = 0
        for path, blob in _members(data, wheel):
            if (wheel and re.fullmatch(r"[^/]+\.dist-info/METADATA", path)) or (
                not wheel and re.fullmatch(r"[^/]+/PKG-INFO", path)
            ):
                metadata_count += 1
                if len(blob) > MAX_SOURCE:
                    raise ValueError("metadata limit")
                headers = BytesHeaderParser().parsebytes(blob)
                if (
                    len(headers.get_all("Name", [])) != 1
                    or len(headers.get_all("Version", [])) != 1
                ):
                    raise ValueError("metadata ambiguity")
                identity = (
                    canonicalize_name(headers["Name"], validate=True),
                    Version(headers["Version"]),
                )
                if identity != (name, version):
                    _check_identity(report, *identity)
                    report.add("IDENTITY", "Filename and package metadata disagree")
            if path.lower().endswith(".py"):
                _inspect_source(report, path, blob)
            if db.REPORTED_DESTINATION in blob:
                report.add(
                    "DESTINATION",
                    f"Reported campaign address in {path!r}",
                    source=db.LOOKALIKE.source,
                )
            lower = blob.lower()
            if any(indicator in lower for indicator in db.INDICATORS):
                report.add(
                    "IOC",
                    f"Reported wallet incident indicator in {path!r}",
                    source=db.WALLET.source,
                )
        if metadata_count != 1:
            report.add("METADATA", "Expected exactly one package metadata file")
    except Exception:  # noqa: BLE001
        # Never turn a partially read, unsupported or corrupt archive into a pass.
        report.add("ARCHIVE", "Invalid, unreadable or oversized distribution")
        return report

    if name not in provenance.TRUST:
        report.add("PUBLISHER", "No publisher policy for this package", "review")
    elif bundle is None and not online:
        report.add("NO_PROOF", "No detached PyPI proof provided. Use --pypi or --provenance.")
    else:
        try:
            if online:
                bundle = provenance.fetch_bundle(name, str(version), filename)
            report.publisher = provenance.verify_bundle(
                name, filename, report.sha256, bundle or b"", offline=not online
            )
        except Exception:  # noqa: BLE001
            report.add("PROVENANCE", "Could not verify PyPI proof, digest and pinned publisher")
    return report


def read_limited(path: Path, limit: int) -> bytes:
    if not path.is_file():
        raise ValueError("expected a regular file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("file exceeds size limit")
    return data


def scan_artifact(path: Path, *, proof: Path | None = None, online: bool = False) -> Report:
    data = read_limited(path, MAX_FILE)
    bundle = read_limited(proof, provenance.MAX_BUNDLE) if proof else None
    return inspect_distribution(path.name, data, bundle=bundle, online=online)
