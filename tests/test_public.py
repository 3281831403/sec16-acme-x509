"""Public acceptance tests for ACME order handling."""

from __future__ import annotations

import pytest

from acmex509 import (
    STAGES,
    accept_order,
    check_authz,
    check_csr,
    compile_directory,
    finalize,
    issue_certificate,
    profile,
    run_order,
    verify_challenge,
)

URL = "https://acme.example/directory"
ISSUER = "CN=ACME Root"
NAMES = ["a.example.com", "b.example.com"]


def directory(**over):
    raw = {
        "url": URL,
        "new_order": URL + "/new-order",
        "issuer": ISSUER,
        "nonce_len": 16,
        "algorithms": ["es256", "rs256"],
        "challenges": ["dns-01", "http-01"],
        "cert_lifetime": 86400,
        "wildcards": False,
    }
    raw.update(over)
    return {"directory": raw}


def order(**over):
    raw = {
        "status": "pending",
        "identifiers": [{"type": "dns", "value": name} for name in NAMES],
        "expires": 2000,
        "not_before": 500,
        "not_after": 1500,
        "retry": 2,
    }
    raw.update(over)
    return raw


def authz(**over):
    body = {"items": [{"identifier": name, "status": "valid"} for name in NAMES]}
    body.update(over)
    return body["items"]


def challenge(**over):
    raw = {"type": "dns-01", "token": "Q" * 32, "status": "valid"}
    raw.update(over)
    return raw


def csr(**over):
    raw = {
        "san": list(NAMES),
        "algorithm": "es256",
        "signature": True,
        "common_name": NAMES[0],
    }
    raw.update(over)
    return raw


def cert(**over):
    raw = {
        "chain": [
            {"subject": "CN=a.example.com", "issuer": "CN=ACME Intermediate"},
            {"subject": "CN=ACME Intermediate", "issuer": ISSUER},
        ],
        "not_before": 600,
        "not_after": 1400,
    }
    raw.update(over)
    return raw


def ready(**over):
    return compile_directory(directory(**over))


def ordered(**over):
    return accept_order(ready(), order(**over), 1000)


def authorized(**over):
    return check_authz(ordered(), authz(**over))


def challenged(**over):
    return verify_challenge(authorized(), challenge(**over))


def bound(**over):
    return check_csr(challenged(), csr(**over))


def finalized(**over):
    return finalize(bound())


def test_directory_bounds_are_enforced():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["identifiers"] == [1, 3]
    assert front["nonce"] == [8, 32]
    assert front["algorithms"] == ["es256", "rs256"]
    assert ready()["state"] == "ready"

    with pytest.raises(ValueError):
        ready(nonce_len=0)
    with pytest.raises(ValueError):
        ready(nonce_len=40)
    with pytest.raises(ValueError):
        ready(algorithms=["es256", "es256"])


def test_wildcard_needs_directory_permission():
    wild = order(identifiers=[{"type": "dns", "value": "*.example.com"}])
    with pytest.raises(ValueError):
        accept_order(ready(), wild, 1000)
    state = accept_order(ready(wildcards=True), wild, 1000)
    assert state["state"] == "ordered" and state["identifiers"] == ["*.example.com"]


def test_authorization_must_cover_every_identifier():
    partial = check_authz(ordered(), [{"identifier": NAMES[0], "status": "valid"}])
    assert partial["state"] == "skipped" and partial["reason"] == "coverage"
    assert authorized()["authorized"] == NAMES


def test_csr_names_and_algorithm_are_bound():
    with pytest.raises(ValueError):
        check_csr(challenged(), csr(san=NAMES + ["c.example.com"]))
    assert bound()["state"] == "bound"

    strict = compile_directory(directory(algorithms=["rs256"]))
    state = check_csr(verify_challenge(check_authz(accept_order(strict, order(), 1000), authz()), challenge()), csr(algorithm="rs256"))
    assert state["state"] == "bound" and state["algorithm"] == "rs256"


def test_certificate_is_capped_by_order_expiry():
    done = run_order(directory(), order(), authz(), challenge(), csr(), cert(), 1000)
    assert done["state"] == "issued" and done["stages"] == list(STAGES)
    assert done["lifetime"] == 800 and done["certificate"] == "crt_a.example.com"
    assert done == run_order(directory(), order(), authz(), challenge(), csr(), cert(), 1000)

    blocked = run_order(directory(), order(), authz(), challenge(), csr(), cert(not_after=5600), 1000)
    assert blocked["state"] == "rejected" and blocked["stage"] == "cert"