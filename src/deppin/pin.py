"""Deterministic dependency pin checks.

Manifests and registries are plain mappings so callers can load them from
JSON or YAML without pulling in a schema library.

The invariant across every function is that a declaration resolves to exactly
one version: a range declaration is never accepted, not even when a caller
passes a lenient policy.  Pins carry an algorithm-qualified digest that must
match the registry entry exactly, and an upgrade has to be an explicit,
recorded change.
"""

from __future__ import annotations

import hmac
import re
from collections.abc import Mapping
from typing import Any

_EXACT_RE = re.compile(r"^==\s*(\d+(?:\.\d+)*)$")
_RANGE_MARKERS = (">=", "<=", "!=", "~=", ">", "<", "^", "*", ",", "||")


def _declares_range(text: str) -> bool:
    return any(marker in text for marker in _RANGE_MARKERS)


def _version_tuple(version: str) -> tuple[int, ...] | None:
    parts = version.split(".")
    if not parts or any(not part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts)


def _compare_versions(left: str, right: str) -> int | None:
    """Compare two numeric versions, padding the shorter one with zeros."""

    left_tuple = _version_tuple(left)
    right_tuple = _version_tuple(right)
    if left_tuple is None or right_tuple is None:
        return None
    width = max(len(left_tuple), len(right_tuple))
    padded_left = left_tuple + (0,) * (width - len(left_tuple))
    padded_right = right_tuple + (0,) * (width - len(right_tuple))
    if padded_left < padded_right:
        return -1
    if padded_left > padded_right:
        return 1
    return 0


def _split_hash(value: Any) -> tuple[str | None, str]:
    """Split an ``algorithm:digest`` value into its two parts."""

    if not isinstance(value, str):
        return None, ""
    text = value.strip()
    if not text:
        return None, ""
    if ":" not in text:
        return None, text
    algorithm, digest = text.split(":", 1)
    return algorithm.strip().lower() or None, digest.strip()


def _normalize_algorithm(value: Any) -> str | None:
    if isinstance(value, str):
        return value.strip().lower() or None
    return None


def _is_ascii(value: str) -> bool:
    """Return true when the text is plain ASCII.

    ``hmac.compare_digest`` raises on non-ASCII strings, so digest values are
    screened first; a digest is always ASCII, and anything else is invalid.
    """

    try:
        value.encode("ascii")
    except (UnicodeEncodeError, AttributeError):
        return False
    return True


def _declared_digest(
    value: Any, algorithm_hint: Any = None
) -> tuple[str | None, str | None]:
    """Split an algorithm-qualified digest into (algorithm, digest).

    The documented form is ``algorithm:digest``. A bare digest is not a valid
    declaration and yields ``(None, None)``.
    """

    algorithm, digest = _split_hash(value)
    if algorithm is None or not digest:
        return None, None
    hint = _normalize_algorithm(algorithm_hint)
    if hint is not None and hint != algorithm:
        return None, None
    return algorithm, digest


def _entry_version(entry: Mapping[str, Any]) -> str | None:
    if not isinstance(entry, Mapping):
        return None
    spec = entry.get("spec")
    if not isinstance(spec, str):
        return None
    match = _EXACT_RE.match(spec.strip())
    return match.group(1) if match else None


def _record_for(
    entry: Mapping[str, Any], registry: Mapping[str, Any]
) -> Mapping[str, Any] | None:
    if not isinstance(entry, Mapping) or not isinstance(registry, Mapping):
        return None
    name = entry.get("name")
    version = _entry_version(entry)
    if not isinstance(name, str) or not name or version is None:
        return None
    versions = registry.get(name)
    if not isinstance(versions, Mapping):
        return None
    record = versions.get(version)
    return record if isinstance(record, Mapping) else None


def _upgrade_record(entry: Mapping[str, Any]) -> Mapping[str, Any] | None:
    record = entry.get("upgrade") if isinstance(entry, Mapping) else None
    return record if isinstance(record, Mapping) else None


def _audit_complete(
    record: Mapping[str, Any] | None, before: str, after: str
) -> bool:
    """Return true when the record names both versions and a reason."""

    if record is None:
        return False
    for field in ("from", "to", "reason"):
        value = record.get(field)
        if not isinstance(value, str) or not value.strip():
            return False
    from_version = str(record["from"]).strip()
    to_version = str(record["to"]).strip()
    if _compare_versions(from_version, before) != 0:
        return False
    return _compare_versions(to_version, after) == 0


def parse_manifest(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """Return a normalized view of a manifest.

    Dependencies are keyed by package name. Repeated declarations are listed
    separately, once per package, and the first declaration supplies the
    effective entry, which keeps parsing deterministic when the input contains
    conflicts.
    """

    if not isinstance(manifest, Mapping):
        raise TypeError("manifest must be a mapping")

    raw_dependencies = manifest.get("dependencies", [])
    if not isinstance(raw_dependencies, (list, tuple)):
        raise TypeError("dependencies must be a sequence")

    dependencies: dict[str, dict[str, Any]] = {}
    duplicates: list[str] = []

    for item in raw_dependencies:
        if not isinstance(item, Mapping):
            raise TypeError("each dependency must be a mapping")
        record = dict(item)
        name = record.get("name")
        spec = record.get("spec")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("dependency name must be a non-empty string")
        if not isinstance(spec, str) or not spec.strip():
            raise ValueError("dependency spec must be a non-empty string")
        name = name.strip()
        spec = spec.strip()
        record["name"] = name
        record["spec"] = spec
        if name in dependencies:
            if name not in duplicates:
                duplicates.append(name)
            continue
        dependencies[name] = record

    upgrades = manifest.get("upgrades") or []
    if not isinstance(upgrades, (list, tuple)):
        raise TypeError("upgrades must be a sequence")

    return {
        "project": str(manifest.get("name", "")),
        "dependencies": dependencies,
        "duplicates": list(duplicates),
        "upgrades": list(upgrades),
    }


def check_exact(spec: str) -> bool:
    """Return true when spec pins one numeric version with a double equals."""

    if not isinstance(spec, str):
        return False
    return _EXACT_RE.match(spec.strip()) is not None


def check_range(spec: str, policy: Mapping[str, Any] | None = None) -> bool:
    """Return true only for an exact pin without any range syntax.

    Range declarations are rejected outright.  A policy hint asking for
    leniency never makes a range acceptable, so the argument is accepted for
    signature compatibility but deliberately ignored.
    """

    del policy
    if not isinstance(spec, str):
        return False
    text = spec.strip()
    if not text:
        return False
    if _declares_range(text):
        return False
    return check_exact(text)


def check_digest(
    entry: Mapping[str, Any], registry: Mapping[str, Any]
) -> bool:
    """Return true when the entry digest matches the registered digest.

    The digest is mandatory and must be written as ``algorithm:digest``.  The
    algorithm and the digest value both have to match the registry entry
    exactly; a bare digest or a different algorithm is rejected.
    """

    if not isinstance(entry, Mapping):
        return False
    provided = entry.get("hash")
    if not provided:
        return False
    declared_algorithm, provided_digest = _declared_digest(
        provided, entry.get("algorithm")
    )
    if declared_algorithm is None:
        return False

    record = _record_for(entry, registry)
    if record is None:
        return False

    registered_algorithm, registered_digest = _declared_digest(
        record.get("digest"), record.get("algorithm")
    )
    if registered_algorithm is None or registered_digest is None:
        return False
    if declared_algorithm != registered_algorithm:
        return False

    if not _is_ascii(provided_digest) or not _is_ascii(registered_digest):
        return False
    return hmac.compare_digest(provided_digest, registered_digest)


def check_upgrade(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    policy: Mapping[str, Any] | None = None,
) -> bool:
    """Return true for a same-version entry or a recorded upgrade.

    Versions are compared numerically, so 2.10.0 is newer than 2.9.0.  A move
    to another version must carry a complete audit record naming both versions
    and a reason.  A downgrade is rejected unless the policy explicitly allows
    it, and it still needs the same audit record.
    """

    policy = policy or {}
    before_version = _entry_version(before)
    after_version = _entry_version(after)
    if before_version is None or after_version is None:
        return False
    order = _compare_versions(before_version, after_version)
    if order is None:
        return False
    if order == 0:
        return True
    record = _upgrade_record(after)
    if not _audit_complete(record, before_version, after_version):
        return False
    if order < 0:
        return True
    if not policy.get("allow_downgrade", False):
        return False
    return True


def resolve(
    manifest: Mapping[str, Any], registry: Mapping[str, Any]
) -> dict[str, dict[str, Any]]:
    """Resolve every dependency at the version named by its pin.

    Resolution never chooses a version on its own: the pinned version is
    looked up as-is, and a range declaration is rejected rather than treated
    as a solver input.
    """

    if not isinstance(registry, Mapping):
        raise TypeError("registry must be a mapping")

    parsed = parse_manifest(manifest)
    resolved: dict[str, dict[str, Any]] = {}

    for name, entry in parsed["dependencies"].items():
        version = _entry_version(entry)
        if version is None:
            raise ValueError(f"dependency {name} is not pinned to an exact version")
        versions = registry.get(name)
        if not isinstance(versions, Mapping) or not versions:
            raise LookupError(f"no registered versions for {name}")
        record = versions.get(version)
        if not isinstance(record, Mapping):
            raise LookupError(f"no registry record for {name} {version}")
        resolved[name] = {
            "name": name,
            "version": version,
            "spec": entry["spec"],
            "digest": record.get("digest"),
            "algorithm": record.get("algorithm"),
        }

    return resolved


def validate_manifest(manifest: Mapping[str, Any]) -> list[str]:
    """Return problems found in a manifest as category:name strings."""

    parsed = parse_manifest(manifest)
    problems: list[str] = []

    for name, entry in parsed["dependencies"].items():
        if not check_range(entry["spec"]):
            problems.append(f"range:{name}")
        if not entry.get("hash"):
            problems.append(f"missing_digest:{name}")

    for name in parsed["duplicates"]:
        problems.append(f"duplicate:{name}")

    return problems


def pin_batch(
    projects: Mapping[str, Mapping[str, Any]], registry: Mapping[str, Any]
) -> dict[str, dict[str, Any]]:
    """Validate several projects and return one result per project.

    Each project is parsed and resolved on its own; a failure in one project
    never leaks state or results into another.
    """

    if not isinstance(projects, Mapping):
        raise TypeError("projects must be a mapping")

    results: dict[str, dict[str, Any]] = {}

    for project, manifest in projects.items():
        problems: list[str] = []
        try:
            problems = validate_manifest(manifest)
            resolved = resolve(manifest, registry)
        except (TypeError, ValueError, LookupError, KeyError) as exc:
            results[project] = {
                "ok": False,
                "resolved": {},
                "problems": problems + [f"resolve:{exc}"],
            }
            continue
        results[project] = {
            "ok": not problems,
            "resolved": resolved,
            "problems": problems,
        }

    return results
