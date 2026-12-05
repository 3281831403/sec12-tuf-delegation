"""TUF delegated targets: role metadata, signature thresholds, path walking."""

from __future__ import annotations

import hashlib
import hmac
import json

ERROR = "invalid tuf metadata"
STAGES = ("parse", "verify", "delegate", "policy", "resolve")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
ROLES = ("root", "targets")
HEX_CHARS = frozenset("0123456789abcdef")
HASH_ALGS = ("sha256",)
ROOT_THRESHOLD = 2
STRICT_THRESHOLD = 2
MAX_KEYS = 8
MAX_TARGETS = 16
MAX_DELEGATIONS = 8
MAX_DEPTH = 3
MAX_PATH = 128
MAX_ROLE = 32
MAX_PUBLIC = 64
MAX_SIGNATURES = 4
MAX_WANTED = 8
WILDCARD = "*"


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hexid(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX_CHARS for char in value):
        raise ValueError(ERROR)
    return value


def keyid_for(public):
    """Derive the key id a verifier expects for one public key string."""
    text = _text(public, MAX_PUBLIC)
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:32]


def canonical_meta(meta):
    """Serialize metadata into the exact bytes a role signature covers."""
    return json.dumps(
        meta, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _path(value):
    text = _text(value, MAX_PATH)
    if text.startswith("/") or "\\" in text or ".." in text.split("/"):
        raise ValueError(ERROR)
    return text


def _pattern(value):
    text = _text(value, MAX_PATH)
    if "\\" in text or ".." in text.split("/"):
        raise ValueError(ERROR)
    return text


def _role_name(value):
    text = _text(value, MAX_ROLE)
    if not text[0].islower():
        raise ValueError(ERROR)
    if any(char not in "abcdefghijklmnopqrstuvwxyz0123456789-" for char in text):
        raise ValueError(ERROR)
    return text


def _reject(stage, reason, policy=DEFAULT_POLICY):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "targets": [],
        "roles": [],
        "broad": [],
        "policy": policy,
    }


def profile(policy=DEFAULT_POLICY):
    """Report the trust policy vocabulary and the metadata budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "roles": list(ROLES),
        "root_threshold": ROOT_THRESHOLD,
        "strict_threshold": STRICT_THRESHOLD,
        "max_keys": MAX_KEYS,
        "max_targets": MAX_TARGETS,
        "max_delegations": MAX_DELEGATIONS,
        "max_depth": MAX_DEPTH,
        "hash_algs": list(HASH_ALGS),
        "stages": list(STAGES),
    }


def _parse_signatures(entries):
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_SIGNATURES:
        raise ValueError(ERROR)
    out = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"keyid", "sig"}:
            raise ValueError(ERROR)
        keyid = _hexid(entry["keyid"], 32)
        if not isinstance(entry["sig"], str):
            raise ValueError(ERROR)
        out.append({"keyid": keyid, "sig": entry["sig"]})
    return out


def _parse_root_keys(raw):
    if not isinstance(raw, dict) or not 1 <= len(raw) <= MAX_KEYS:
        raise ValueError(ERROR)
    keys = {}
    for keyid, public in raw.items():
        if not isinstance(keyid, str) or _hexid(keyid, 32) != keyid:
            raise ValueError(ERROR)
        text = _text(public, MAX_PUBLIC)
        if keyid_for(text) != keyid:
            raise ValueError(ERROR)
        keys[keyid] = text
    return keys


def _parse_role_spec(raw, keys):
    if not isinstance(raw, dict) or set(raw) != {"keyids", "threshold"}:
        raise ValueError(ERROR)
    keyids = raw["keyids"]
    if not isinstance(keyids, list) or not 1 <= len(keyids) <= 3:
        raise ValueError(ERROR)
    resolvable = []
    for item in keyids:
        keyid = _hexid(item, 32)
        if keyid not in keys:
            raise ValueError(ERROR)
        if keyid in resolvable:
            raise ValueError(ERROR)
        resolvable.append(keyid)
    threshold = _count(raw["threshold"], 1, 3)
    if threshold > len(resolvable):
        raise ValueError(ERROR)
    return {"keyids": tuple(sorted(resolvable)), "threshold": threshold}


def _parse_targets(raw):
    if not isinstance(raw, dict) or len(raw) > MAX_TARGETS:
        raise ValueError(ERROR)
    out = []
    for path, entry in raw.items():
        name = _path(path)
        if not isinstance(entry, dict) or set(entry) != {"length", "hashes"}:
            raise ValueError(ERROR)
        length = _count(entry["length"], 0, 10**9)
        hashes = entry["hashes"]
        if not isinstance(hashes, dict) or set(hashes) != set(HASH_ALGS):
            raise ValueError(ERROR)
        out.append(
            {
                "path": name,
                "length": length,
                "sha256": _hexid(hashes["sha256"], 64),
            }
        )
    return sorted(out, key=lambda item: item["path"])


def _parse_delegations(raw):
    if not isinstance(raw, dict) or set(raw) != {"roles"}:
        raise ValueError(ERROR)
    entries = raw["roles"]
    if not isinstance(entries, list) or len(entries) > MAX_DELEGATIONS:
        raise ValueError(ERROR)
    out = []
    names = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError(ERROR)
        if set(entry) != {"name", "keyids", "threshold", "paths", "terminating"}:
            raise ValueError(ERROR)
        name = _role_name(entry["name"])
        if name in names:
            raise ValueError(ERROR)
        names.append(name)
        keyids = entry["keyids"]
        if not isinstance(keyids, list) or not 1 <= len(keyids) <= 3:
            raise ValueError(ERROR)
        resolvable = []
        for item in keyids:
            keyid = _hexid(item, 32)
            if keyid in resolvable:
                raise ValueError(ERROR)
            resolvable.append(keyid)
        threshold = _count(entry["threshold"], 1, 3)
        if threshold > len(resolvable):
            raise ValueError(ERROR)
        patterns = entry["paths"]
        if not isinstance(patterns, list) or not 1 <= len(patterns) <= 4:
            raise ValueError(ERROR)
        clean = []
        for item in patterns:
            pattern = _pattern(item)
            if pattern in clean:
                raise ValueError(ERROR)
            clean.append(pattern)
        if not isinstance(entry["terminating"], bool):
            raise ValueError(ERROR)
        out.append(
            {
                "name": name,
                "keyids": tuple(sorted(resolvable)),
                "threshold": threshold,
                "paths": tuple(clean),
                "terminating": entry["terminating"],
            }
        )
    return sorted(out, key=lambda item: item["name"])


def parse_metadata(document, role):
    """Validate one metadata document and normalize its target and role order."""
    if role not in ROLES:
        raise ValueError(ERROR)
    if not isinstance(document, dict) or set(document) != {"signed", "signatures"}:
        raise ValueError(ERROR)
    signed = document["signed"]
    if not isinstance(signed, dict):
        raise ValueError(ERROR)
    fields = {"_type", "version", "expires"}
    if role == "root":
        fields |= {"keys", "roles"}
    else:
        fields |= {"targets", "delegations"}
    if set(signed) != fields or signed["_type"] != role:
        raise ValueError(ERROR)
    version = _count(signed["version"], 1, 10**6)
    expires = _count(signed["expires"], 0, 10**10)
    state = {
        "state": "parsed",
        "role": role,
        "version": version,
        "expires": expires,
        "signed": signed,
        "signatures": _parse_signatures(document["signatures"]),
        "keys": {},
        "roles": {},
        "targets": [],
        "delegations": [],
    }
    if role == "root":
        keys = _parse_root_keys(signed["keys"])
        roles = signed["roles"]
        if not isinstance(roles, dict) or set(roles) != {"targets"}:
            raise ValueError(ERROR)
        state["keys"] = keys
        state["roles"] = {"targets": _parse_role_spec(roles["targets"], keys)}
    else:
        state["targets"] = _parse_targets(signed["targets"])
        state["delegations"] = _parse_delegations(signed["delegations"])
    state["stage"] = "parse"
    state["stages"] = list(STAGES[:1])
    return state


def _proof(signature):
    if not isinstance(signature, str) or len(signature) != 64:
        raise ValueError(ERROR)
    if any(char not in HEX_CHARS for char in signature):
        raise ValueError(ERROR)
    return signature


def _verify_proofs(state, keys, allowed, threshold, anchors):
    payload = canonical_meta(state["signed"])
    seen = []
    for entry in state["signatures"]:
        keyid = entry["keyid"]
        if keyid not in keys or keyid not in allowed:
            raise ValueError(ERROR)
        expected = hmac.new(
            keys[keyid].encode("ascii"), payload, hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, _proof(entry["sig"])):
            raise ValueError(ERROR)
        if keyid in seen:
            raise ValueError(ERROR)
        seen.append(keyid)
    if len(set(seen)) < threshold:
        raise ValueError(ERROR)
    if anchors and not set(seen) & set(anchors):
        raise ValueError(ERROR)
    return sorted(set(seen))


def verify_root(parsed, keys, anchors):
    """Check the self signed root role against the trust anchors."""
    if parsed.get("state") != "parsed" or parsed.get("role") != "root":
        return parsed
    if not isinstance(keys, dict) or not keys:
        raise ValueError(ERROR)
    if not isinstance(anchors, (tuple, list)) or not anchors:
        raise ValueError(ERROR)
    signers = _verify_proofs(
        parsed, keys, tuple(parsed["keys"]), ROOT_THRESHOLD, tuple(anchors)
    )
    state = dict(parsed)
    state["signers"] = signers
    state["state"] = "trusted"
    state["stage"] = "verify"
    state["stages"] = list(STAGES[:2])
    return state


def verify_targets(parsed, trusted, keys):
    """Check the targets role against the key set the root role delegated."""
    if parsed.get("state") != "parsed" or parsed.get("role") != "targets":
        return parsed
    if trusted.get("state") != "trusted":
        return parsed
    spec = trusted["roles"]["targets"]
    signers = _verify_proofs(
        parsed, keys, spec["keyids"], spec["threshold"], ()
    )
    state = dict(parsed)
    state["signers"] = signers
    state["state"] = "verified"
    state["stage"] = "verify"
    state["stages"] = list(STAGES[:2])
    return state


def _matches(patterns, path):
    for pattern in patterns:
        if pattern == WILDCARD:
            return True
        if pattern.endswith("/") and path.startswith(pattern):
            return True
        if pattern == path:
            return True
    return False


def _descend(path, roles, bundle, keys, depth):
    consulted = []
    for role in sorted(roles, key=lambda item: item["name"]):
        if not _matches(role["paths"], path):
            continue
        document = bundle["delegated"].get(role["name"])
        if document is None:
            raise ValueError(ERROR)
        parsed = parse_metadata(document, "targets")
        _verify_proofs(parsed, keys, role["keyids"], role["threshold"], ())
        consulted.append(
            {
                "name": role["name"],
                "threshold": role["threshold"],
                "depth": depth + 1,
                "broad": WILDCARD in role["paths"],
                "terminating": role["terminating"],
            }
        )
        for item in parsed["targets"]:
            if item["path"] == path:
                return dict(item, role=role["name"], depth=depth + 1), consulted
        nested = parsed["delegations"]
        if nested:
            if depth + 2 > MAX_DEPTH:
                raise ValueError(ERROR)
            found, deeper = _descend(path, nested, bundle, keys, depth + 1)
            consulted.extend(deeper)
            if found is not None:
                return found, consulted
        if role["terminating"]:
            raise ValueError(ERROR)
    return None, consulted


def walk_delegations(verified, bundle, keys, wanted):
    """Resolve every wanted path through the delegation graph."""
    if verified.get("state") != "verified":
        return verified
    if not isinstance(bundle, dict) or not isinstance(bundle.get("delegated"), dict):
        raise ValueError(ERROR)
    resolved = []
    consulted = []
    for path in sorted(wanted):
        found = None
        for item in verified["targets"]:
            if item["path"] == path:
                found = dict(item, role="targets", depth=0)
                break
        if found is None:
            found, deeper = _descend(
                path, verified["delegations"], bundle, keys, 0
            )
            consulted.extend(deeper)
        if found is None:
            raise ValueError(ERROR)
        resolved.append(found)
    state = dict(verified)
    state["targets"] = sorted(resolved, key=lambda item: item["path"])
    unique = {item["name"]: item for item in consulted}
    state["consulted"] = sorted(unique.values(), key=lambda item: item["name"])
    state["depth"] = max([item["depth"] for item in resolved] + [0])
    state["state"] = "walked"
    state["stage"] = "delegate"
    state["stages"] = list(STAGES[:3])
    return state


def judge_policy(state, policy=DEFAULT_POLICY, now=0, floor=1):
    """Judge freshness, anti rollback and the delegation policy."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "walked":
        return state
    if state["expires"] <= now:
        raise ValueError(ERROR)
    if state["version"] < floor:
        raise ValueError(ERROR)
    broad = sorted(item["name"] for item in state["consulted"] if item["broad"])
    if policy == "strict":
        if broad or any(item["threshold"] < STRICT_THRESHOLD for item in state["consulted"]):
            raise ValueError(ERROR)
    state = dict(state)
    state["policy"] = policy
    state["broad"] = broad
    state["state"] = "judged"
    state["stage"] = "policy"
    state["stages"] = list(STAGES[:4])
    return state


def run_resolution(bundle, keys, anchors, wanted, policy=DEFAULT_POLICY, now=0, floor=1):
    """Walk parse, verify, delegate, policy and resolve over one metadata bundle."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(wanted, list) or not 1 <= len(wanted) <= MAX_WANTED:
        raise ValueError(ERROR)
    paths = []
    for item in wanted:
        path = _path(item)
        if path in paths:
            raise ValueError(ERROR)
        paths.append(path)
    if not isinstance(bundle, dict) or set(bundle) != {"root", "targets", "delegated"}:
        raise ValueError(ERROR)
    try:
        root = parse_metadata(bundle["root"], "root")
    except ValueError:
        return _reject("parse", "malformed_root", policy)
    try:
        trusted = verify_root(root, keys, anchors)
    except ValueError:
        return _reject("verify", "root_signature", policy)
    try:
        targets = parse_metadata(bundle["targets"], "targets")
    except ValueError:
        return _reject("parse", "malformed_targets", policy)
    try:
        verified = verify_targets(targets, trusted, keys)
    except ValueError:
        return _reject("verify", "targets_signature", policy)
    try:
        walked = walk_delegations(verified, bundle, keys, paths)
    except ValueError:
        return _reject("delegate", "delegation_denied", policy)
    try:
        judged = judge_policy(walked, policy, now, floor)
    except ValueError:
        return _reject("policy", "policy_denied", policy)
    return {
        "state": "resolved",
        "stage": "resolve",
        "reason": "",
        "stages": list(STAGES),
        "targets": [dict(item) for item in judged["targets"]],
        "roles": [item["name"] for item in judged["consulted"]],
        "broad": list(judged["broad"]),
        "depth": judged["depth"],
        "policy": policy,
    }