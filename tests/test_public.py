from deppin import (
    check_digest,
    check_range,
    parse_manifest,
    pin_batch,
    resolve,
)

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_D = "d" * 64


def dependency(name="requests", spec="==2.31.0", digest=f"sha256:{SHA_A}"):
    return {"name": name, "spec": spec, "hash": digest}


def manifest(dependencies, name="alpha"):
    return {"name": name, "dependencies": dependencies}


def registry():
    return {
        "requests": {
            "2.31.0": {"digest": f"sha256:{SHA_A}", "algorithm": "sha256"},
            "2.32.0": {"digest": f"sha256:{SHA_B}", "algorithm": "sha256"},
        }
    }


def test_parse_manifest_keeps_first_duplicate_declaration():
    source = manifest(
        [
            dependency(spec="==2.31.0", digest=f"sha256:{SHA_A}"),
            dependency(spec="==2.32.0", digest=f"sha256:{SHA_B}"),
        ]
    )

    parsed = parse_manifest(source)

    assert parsed["duplicates"] == ["requests"]
    assert parsed["dependencies"]["requests"]["spec"] == "==2.31.0"


def test_exact_pin_resolves_to_declared_version():
    resolved = resolve(manifest([dependency()]), registry())

    assert resolved["requests"]["version"] == "2.31.0"


def test_range_declaration_is_rejected():
    assert check_range(">=2.31.0", {}) is False


def test_digest_must_match_registry_value():
    entry = dependency(digest=f"sha256:{SHA_D}")

    assert check_digest(entry, registry()) is False


def test_batch_projects_are_independent():
    projects = {
        "alpha": manifest([dependency(spec="==2.31.0")], name="alpha"),
        "beta": manifest(
            [dependency(spec="==2.32.0", digest=f"sha256:{SHA_B}")], name="beta"
        ),
    }

    results = pin_batch(projects, registry())

    assert results["alpha"]["resolved"]["requests"]["version"] == "2.31.0"
    assert results["beta"]["resolved"]["requests"]["version"] == "2.32.0"