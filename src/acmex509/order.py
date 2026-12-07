"""ACME order handling for X.509 issuance.

Six ordered stages: order, authorization, challenge, CSR, finalize and
certificate. Each stage consumes the state produced by its predecessor.
"""

from __future__ import annotations

import re

ERROR = "invalid acme order"
STAGES = ("order", "authz", "challenge", "csr", "finalize", "cert")
MIN_NONCE = 8
MAX_NONCE = 32
MAX_IDENTIFIERS = 3
MIN_LIFETIME = 60
MAX_LIFETIME = 2592000
ALGORITHMS = ("es256", "rs256")
CHALLENGES = ("dns-01", "http-01")
TOKEN = re.compile(r"\A[A-Za-z0-9_-]{22,64}\Z")
DOMAIN = re.compile(
    r"\A[a-z0-9]([a-z0-9-]*[a-z0-9])?"
    r"(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+\Z"
)


def _valid_identifier(value):
    """A DNS identifier in lowercase domain shape.

    One leftmost ``*.`` wildcard label is accepted syntactically; whether a
    wildcard may proceed is decided from the compiled directory's flag.
    """
    if DOMAIN.match(value) is not None:
        return True
    return value.startswith("*.") and DOMAIN.match(value[2:]) is not None


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report stage order, identifier budget and the accepted vocabularies."""
    return {
        "stages": list(STAGES),
        "identifiers": [1, MAX_IDENTIFIERS],
        "nonce": [MIN_NONCE, MAX_NONCE],
        "lifetime": [MIN_LIFETIME, MAX_LIFETIME],
        "algorithms": list(ALGORITHMS),
        "challenges": list(CHALLENGES),
    }


def compile_directory(document):
    """Validate the directory document the client is pinned to."""
    if not isinstance(document, dict) or set(document) != {"directory"}:
        _fail()
    raw = _exact(
        document["directory"],
        (
            "url",
            "new_order",
            "issuer",
            "nonce_len",
            "algorithms",
            "challenges",
            "cert_lifetime",
            "wildcards",
        ),
    )
    url = _text(raw["url"], 96)
    if not url.startswith("https://"):
        _fail()
    new_order = _text(raw["new_order"], 96)
    if not new_order.startswith(url):
        _fail()
    issuer = _text(raw["issuer"], 96)
    if not issuer.startswith("CN="):
        _fail()
    # A zero nonce length does not switch validation off: the directory pin
    # requires the random length to lie within the closed [8, 32] band.
    nonce = _int(raw["nonce_len"], MIN_NONCE, MAX_NONCE)
    algorithms = []
    for item in _items(raw["algorithms"], 1, len(ALGORITHMS)):
        if item not in ALGORITHMS or item in algorithms:
            _fail()
        algorithms.append(item)
    challenges = []
    for item in _items(raw["challenges"], 1, len(CHALLENGES)):
        if item not in CHALLENGES or item in challenges:
            _fail()
        challenges.append(item)
    lifetime = _int(raw["cert_lifetime"], MIN_LIFETIME, MAX_LIFETIME)
    if not isinstance(raw["wildcards"], bool):
        _fail()
    return {
        "state": "ready",
        "stage": "order",
        "stages": list(STAGES[:1]),
        "url": url,
        "new_order": new_order,
        "issuer": issuer,
        "nonce": nonce,
        "algorithms": algorithms,
        "challenges": challenges,
        "cert_lifetime": lifetime,
        "wildcards": raw["wildcards"],
    }


def accept_order(ready, order, now):
    """Accept a pending order and refuse one whose validity has lapsed."""
    if ready.get("state") != "ready":
        return ready
    body = _exact(
        order, ("status", "identifiers", "expires", "not_before", "not_after", "retry")
    )
    status = _text(body["status"], 16)
    if status != "pending":
        _fail()
    names = []
    for item in _items(body["identifiers"], 1, MAX_IDENTIFIERS):
        entry = _exact(item, ("type", "value"))
        if entry["type"] != "dns":
            _fail()
        value = _text(entry["value"], 96)
        if not _valid_identifier(value):
            _fail()
        if value in names:
            _fail()
        names.append(value)
    if not ready["wildcards"] and any(name.startswith("*.") for name in names):
        _fail()
    expires = _int(body["expires"], 0, 10 ** 9)
    not_before = _int(body["not_before"], 0, 10 ** 9)
    not_after = _int(body["not_after"], 0, 10 ** 9)
    if not_after <= not_before:
        _fail()
    retry = _int(body["retry"], 1, 10)
    stamp = _int(now, 0, 10 ** 9)
    # The deadline is inclusive: a stamp exactly on `expires` is expired.
    if stamp >= expires:
        return _skip("order", "expired")
    state = dict(ready)
    state.update(
        {
            "state": "ordered",
            "stage": "order",
            "stages": list(STAGES[:1]),
            "identifiers": names,
            "expires": expires,
            "not_before": not_before,
            "not_after": not_after,
            "retry": retry,
            "now": stamp,
        }
    )
    return state


def check_authz(ordered, authz):
    """Require exactly one valid authorization per ordered identifier.

    The authorization identifier set must equal the order identifier set:
    a missing entry or an extra entry is a coverage skip, never an issuance.
    A non-valid authorization is treated as pending.
    """
    if ordered.get("state") != "ordered":
        return ordered
    seen = []
    for item in _items(authz, 1, MAX_IDENTIFIERS):
        entry = _exact(item, ("identifier", "status"))
        name = _text(entry["identifier"], 96)
        if name in seen:
            _fail()
        seen.append(name)
        if entry["status"] != "valid":
            return _skip("authz", "pending")
    if set(seen) != set(ordered["identifiers"]):
        return _skip("authz", "coverage")
    state = dict(ordered)
    state.update(
        {
            "state": "authorized",
            "stage": "authz",
            "stages": list(STAGES[:2]),
            "authorized": list(seen),
        }
    )
    return state


def verify_challenge(authorized, challenge):
    """Check the selected challenge type, its token and its outcome."""
    if authorized.get("state") != "authorized":
        return authorized
    body = _exact(challenge, ("type", "token", "status"))
    kind = _text(body["type"], 16)
    if kind not in authorized["challenges"]:
        _fail()
    token = _text(body["token"], 64)
    if TOKEN.match(token) is None:
        _fail()
    if body["status"] != "valid":
        return _skip("challenge", "pending")
    state = dict(authorized)
    state.update(
        {
            "state": "challenged",
            "stage": "challenge",
            "stages": list(STAGES[:3]),
            "challenge": kind,
            "token": token,
        }
    )
    return state


def check_csr(challenged, csr):
    """Bind the CSR to the order: names, key algorithm and proof of possession."""
    if challenged.get("state") != "challenged":
        return challenged
    body = _exact(csr, ("san", "algorithm", "signature", "common_name"))
    if body["algorithm"] not in challenged["algorithms"]:
        _fail()
    names = []
    for item in _items(body["san"], 1, MAX_IDENTIFIERS):
        value = _text(item, 96)
        if not _valid_identifier(value):
            _fail()
        if value in names:
            _fail()
        names.append(value)
    # The SAN set must equal the order identifier set exactly, not merely
    # be a subset of it: a missing name is as invalid as an extra one.
    if set(names) != set(challenged["identifiers"]):
        _fail()
    if body["signature"] is not True:
        _fail()
    common = _text(body["common_name"], 96, 0) if body["common_name"] else ""
    if common and common not in challenged["identifiers"]:
        _fail()
    state = dict(challenged)
    state.update(
        {
            "state": "bound",
            "stage": "csr",
            "stages": list(STAGES[:4]),
            "san": names,
            "algorithm": body["algorithm"],
            "common_name": common,
        }
    )
    return state


def finalize(bound):
    """Refuse to finalize outside the order's own window."""
    if bound.get("state") != "bound":
        return bound
    if bound["now"] < bound["not_before"]:
        return _skip("finalize", "not_yet")
    if bound["now"] >= bound["not_after"]:
        return _skip("finalize", "window")
    state = dict(bound)
    state.update({"state": "finalized", "stage": "finalize", "stages": list(STAGES[:5])})
    return state


def issue_certificate(finalized, cert):
    """Check the chain order and cap the certificate at the order window."""
    if finalized.get("state") != "finalized":
        return finalized
    body = _exact(cert, ("chain", "not_before", "not_after"))
    links = []
    for item in _items(body["chain"], 2, 3):
        link = _exact(item, ("subject", "issuer"))
        subject = _text(link["subject"], 96)
        issuer = _text(link["issuer"], 96)
        if not subject.startswith("CN=") or not issuer.startswith("CN="):
            _fail()
        links.append({"subject": subject, "issuer": issuer})
    for index in range(len(links) - 1):
        if links[index]["issuer"] != links[index + 1]["subject"]:
            _fail()
    if links[-1]["issuer"] != finalized["issuer"]:
        _fail()
    not_before = _int(body["not_before"], 0, 10 ** 9)
    not_after = _int(body["not_after"], 0, 10 ** 9)
    if not_after <= not_before:
        _fail()
    if not_after - not_before > finalized["cert_lifetime"]:
        _fail()
    if not_after > finalized["expires"]:
        _fail()
    return {
        "state": "issued",
        "stage": "cert",
        "stages": list(STAGES),
        "allowed": True,
        "certificate": "crt_" + links[0]["subject"][3:].replace(" ", "_"),
        "chain": links,
        "issuer": links[-1]["issuer"],
        "not_before": not_before,
        "not_after": not_after,
        "lifetime": not_after - not_before,
    }


def run_order(document, order, authz, challenge, csr, cert, now):
    """Drive order, authz, challenge, csr, finalize and cert."""
    try:
        ready = compile_directory(document)
    except (ValueError, TypeError):
        return _rejected("order", "malformed_directory")
    try:
        accepted = accept_order(ready, order, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("order", "malformed_order")
    if accepted["state"] != "ordered":
        return accepted
    try:
        authorized = check_authz(accepted, authz)
    except (ValueError, TypeError, KeyError):
        return _rejected("authz", "malformed_authz")
    if authorized["state"] != "authorized":
        return authorized
    try:
        challenged = verify_challenge(authorized, challenge)
    except (ValueError, TypeError, KeyError):
        return _rejected("challenge", "malformed_challenge")
    if challenged["state"] != "challenged":
        return challenged
    try:
        bound = check_csr(challenged, csr)
    except (ValueError, TypeError, KeyError):
        return _rejected("csr", "malformed_csr")
    if bound["state"] != "bound":
        return bound
    try:
        done = finalize(bound)
    except (ValueError, TypeError, KeyError):
        return _rejected("finalize", "malformed_finalize")
    if done["state"] != "finalized":
        return done
    try:
        return issue_certificate(done, cert)
    except (ValueError, TypeError, KeyError):
        return _rejected("cert", "malformed_cert")