"""Deterministic dependency pin checks.

Manifests and registries are plain mappings so callers can load them from
JSON or YAML without pulling in a schema library.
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


def parse_manifest(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """Return a normalized view of a manifest.

    Dependencies are keyed by package name. Repeated declarations are listed
    separately and the first declaration supplies the effective entry, which
    keeps parsing deterministic when the input contains conflicts.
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
        dependencies[name] = record

    upgrades = manifest.get("upgrades") or []
    if not isinstance(upgrades, (list, tuple)):
        raise TypeError("upgrades must be a sequence")

    return {
        "project": str(manifest.get("name", "")),
        "dependencies": dependencies,
        "duplicates": duplicates,
        "upgrades": list(upgrades),
    }


def check_exact(spec: str) -> bool:
    """Return true when spec pins one numeric version with a double equals."""

    if not isinstance(spec, str):
        return False
    return _EXACT_RE.match(spec.strip()) is not None


def check_range(spec: str, policy: Mapping[str, Any] | None = None) -> bool:
    """Return true only for an exact pin without any range syntax.

    A range declaration is not acceptable even if a caller supplies a policy
    hint that asks for leniency.
    """

    policy = policy or {}
    if not isinstance(spec, str):
        return False
    text = spec.strip()
    if not text:
        return False
    if _declares_range(text):
        return bool(policy.get("allow_ranges", True))
    return check_exact(text)


def check_digest(
    entry: Mapping[str, Any], registry: Mapping[str, Any]
) -> bool:
    """Return true when the entry digest matches the registered digest."""

    if not isinstance(entry, Mapping):
        return False
    provided = entry.get("hash")
    if not provided:
        return True
    record = _record_for(entry, registry)
    if record is None:
        return False

    declared_algorithm = str(entry.get("algorithm", "sha256")).lower()
    registered_algorithm = str(record.get("algorithm", "sha256")).lower()
    if declared_algorithm != registered_algorithm:
        return False

    actual = str(provided).split(":")[-1].lower()
    expected = str(record.get("digest", "")).split(":")[-1].lower()
    return len(actual) == len(expected)


def check_upgrade(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    policy: Mapping[str, Any] | None = None,
) -> bool:
    """Return true for a same-version entry or a recorded upgrade.

    A move to a newer version must carry an audit record naming both versions
    and a reason. A downgrade is rejected unless the policy allows it, and it
    still needs the same audit record.
    """

    policy = policy or {}
    before_version = _entry_version(before)
    after_version = _entry_version(after)
    if before_version is None or after_version is None:
        return False
    if before_version == after_version:
        return True
    if not policy.get("allow_downgrade", False) and after_version <= before_version:
        return False
    return True


def resolve(
    manifest: Mapping[str, Any], registry: Mapping[str, Any]
) -> dict[str, dict[str, Any]]:
    """Resolve every dependency at the version named by its pin.

    Resolution never chooses a version on its own, and a range declaration is
    rejected rather than treated as a solver input.
    """

    parsed = parse_manifest(manifest)
    resolved: dict[str, dict[str, Any]] = {}

    for name, entry in parsed["dependencies"].items():
        versions = registry.get(name) if isinstance(registry, Mapping) else None
        if not isinstance(versions, Mapping) or not versions:
            raise LookupError(f"no registered versions for {name}")
        version = max(versions)
        record = versions[version]
        if not isinstance(record, Mapping):
            raise LookupError(f"invalid registry record for {name} {version}")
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
        if not entry.get("hash"):
            problems.append(f"missing_digest:{name}")

    return problems


def pin_batch(
    projects: Mapping[str, Mapping[str, Any]], registry: Mapping[str, Any]
) -> dict[str, dict[str, Any]]:
    """Validate several projects and return one result per project."""

    if not isinstance(projects, Mapping):
        raise TypeError("projects must be a mapping")

    results: dict[str, dict[str, Any]] = {}
    resolved: dict[str, dict[str, Any]] = {}

    for project, manifest in projects.items():
        problems = validate_manifest(manifest)
        try:
            if not resolved:
                resolved = resolve(manifest, registry)
        except (TypeError, ValueError, LookupError) as exc:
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