"""Public smoke tests for TUF delegated target resolution."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from tufdeleg import (
    STAGES,
    canonical_meta,
    judge_policy,
    keyid_for,
    parse_metadata,
    profile,
    run_resolution,
    verify_root,
    verify_targets,
    walk_delegations,
)

D1 = "a" * 64
D2 = "b" * 64
NOW = 1_700_000_000
FUTURE = NOW + 1000
TARGET_KEYS = ("targets-a", "targets-b")
DEL_A = ("del-a1", "del-a2")
DEL_B = ("del-b1", "del-b2")


def pair(name):
    public = "pub-" + name
    return keyid_for(public), public


def keymap(*names):
    return dict(pair(name) for name in names)


def sign(name, signed):
    keyid, public = pair(name)
    payload = json.dumps(signed, sort_keys=True, separators=(",", ":")).encode("ascii")
    return {
        "keyid": keyid,
        "sig": hmac.new(public.encode("ascii"), payload, hashlib.sha256).hexdigest(),
    }


def root_signed(targets_keyids=None, threshold=2, version=1, expires=FUTURE):
    if targets_keyids is None:
        targets_keyids = [pair(name)[0] for name in TARGET_KEYS]
    keys = {}
    for name in ("root-a", "root-b") + tuple(TARGET_KEYS):
        keyid, public = pair(name)
        keys[keyid] = public
    return {
        "_type": "root",
        "version": version,
        "expires": expires,
        "keys": keys,
        "roles": {"targets": {"keyids": list(targets_keyids), "threshold": threshold}},
    }


def root_doc(signers=("root-a", "root-b"), **kwargs):
    signed = root_signed(**kwargs)
    return {"signed": signed, "signatures": [sign(name, signed) for name in signers]}


def role_entry(name, keyids, paths, threshold=2, terminating=False):
    return {
        "name": name,
        "keyids": list(keyids),
        "threshold": threshold,
        "paths": list(paths),
        "terminating": terminating,
    }


def targets_signed(entries, delegations=None, version=1, expires=FUTURE):
    return {
        "_type": "targets",
        "version": version,
        "expires": expires,
        "targets": {
            path: {"length": length, "hashes": {"sha256": digest}}
            for path, length, digest in entries
        },
        "delegations": {"roles": list(delegations or [])},
    }


def targets_doc(signers=("targets-a", "targets-b"), **kwargs):
    signed = targets_signed(**kwargs)
    return {"signed": signed, "signatures": [sign(name, signed) for name in signers]}


def trusted_root(keys):
    return verify_root(parse_metadata(root_doc(), "root"), keys, (pair("root-a")[0],))


def test_profile_and_canonical_bytes():
    front = profile()
    assert front["policy"] == "strict"
    assert front["root_threshold"] == 2 and front["strict_threshold"] == 2
    assert front["max_targets"] == 16 and front["max_depth"] == 3
    assert front["stages"] == list(STAGES)
    assert canonical_meta({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    payload = canonical_meta(targets_signed([("app.tar.gz", 10, D1)]))
    assert b" " not in payload
    assert payload.startswith(b'{"_type"')
    with pytest.raises(ValueError):
        profile("loose")


def test_metadata_shape_and_path_confinement():
    signed = targets_signed([("zeta.bin", 1, D1), ("alpha.bin", 2, D2)])
    parsed = parse_metadata({"signed": signed, "signatures": [sign("targets-a", signed)]}, "targets")
    assert parsed["state"] == "parsed" and parsed["stages"] == ["parse"]
    assert [item["path"] for item in parsed["targets"]] == ["alpha.bin", "zeta.bin"]

    for path in ("../escape", "/abs.bin", "dir\\file.bin"):
        broken = targets_signed([(path, 1, D1)])
        with pytest.raises(ValueError):
            parse_metadata({"signed": broken, "signatures": [sign("targets-a", broken)]}, "targets")

    upper = targets_signed([("app.tar.gz", 10, D1.upper())])
    with pytest.raises(ValueError):
        parse_metadata({"signed": upper, "signatures": [sign("targets-a", upper)]}, "targets")

    doubled = targets_signed(
        [("app.tar.gz", 10, D1)],
        delegations=[
            role_entry("dist", [pair("del-a1")[0], pair("del-a2")[0]], ["dist/"]),
            role_entry("dist", [pair("del-b1")[0], pair("del-b2")[0]], ["other/"]),
        ],
    )
    with pytest.raises(ValueError):
        parse_metadata({"signed": doubled, "signatures": [sign("targets-a", doubled)]}, "targets")

    wild = targets_signed(
        [("app.tar.gz", 10, D1)],
        delegations=[role_entry("wide", [pair("del-a1")[0], pair("del-a2")[0]], ["../etc"])],
    )
    with pytest.raises(ValueError):
        parse_metadata({"signed": wild, "signatures": [sign("targets-a", wild)]}, "targets")

    swapped = root_signed()
    swapped["keys"][pair("root-a")[0]] = "pub-other"
    with pytest.raises(ValueError):
        parse_metadata({"signed": swapped, "signatures": [sign("root-a", swapped)]}, "root")


def test_root_and_targets_signature_thresholds():
    keys = keymap("root-a", "root-b", "targets-a", "targets-b", *(DEL_A + DEL_B))
    anchors = (pair("root-a")[0],)
    trusted = verify_root(parse_metadata(root_doc(), "root"), keys, anchors)
    assert trusted["state"] == "trusted"
    assert trusted["stages"] == list(STAGES[:2])
    assert trusted["signers"] == sorted([pair("root-a")[0], pair("root-b")[0]])

    with pytest.raises(ValueError):
        verify_root(parse_metadata(root_doc(signers=("root-a",)), "root"), keys, anchors)

    doubled = root_doc(signers=("root-a", "root-a"))
    with pytest.raises(ValueError):
        verify_root(parse_metadata(doubled, "root"), keys, anchors)

    with pytest.raises(ValueError):
        verify_root(parse_metadata(root_doc(), "root"), keys, (pair("targets-a")[0],))

    good = targets_doc(entries=[("app.tar.gz", 10, D1)])
    assert verify_targets(parse_metadata(good, "targets"), trusted, keys)["state"] == "verified"

    with pytest.raises(ValueError):
        verify_targets(
            parse_metadata(targets_doc(signers=("targets-a",), entries=[("app.tar.gz", 10, D1)]), "targets"),
            trusted,
            keys,
        )

    shouty = {
        "signed": good["signed"],
        "signatures": [dict(entry, sig=entry["sig"].upper()) for entry in good["signatures"]],
    }
    with pytest.raises(ValueError):
        verify_targets(parse_metadata(shouty, "targets"), trusted, keys)

    short = {
        "signed": good["signed"],
        "signatures": [
            dict(good["signatures"][0], sig=good["signatures"][0]["sig"][:63]),
            good["signatures"][1],
        ],
    }
    with pytest.raises(ValueError):
        verify_targets(parse_metadata(short, "targets"), trusted, keys)

    broken_tail = {
        "signed": good["signed"],
        "signatures": [
            dict(good["signatures"][0], sig=good["signatures"][0]["sig"][:32] + "0" * 32),
            good["signatures"][1],
        ],
    }
    with pytest.raises(ValueError):
        verify_targets(parse_metadata(broken_tail, "targets"), trusted, keys)


def test_delegation_walk_honours_terminating_roles():
    keys = keymap("root-a", "root-b", "targets-a", "targets-b", *(DEL_A + DEL_B))
    trusted = trusted_root(keys)
    roles = [
        role_entry("alpha", [pair(name)[0] for name in DEL_A], ["dist/"], terminating=True),
        role_entry("beta", [pair(name)[0] for name in DEL_B], ["dist/"]),
    ]
    main = targets_doc(entries=[("app.tar.gz", 10, D1)], delegations=roles)
    verified = verify_targets(parse_metadata(main, "targets"), trusted, keys)
    alpha_doc = targets_doc(signers=DEL_A, entries=[("dist/other.bin", 4, D2)])
    beta_doc = targets_doc(signers=DEL_B, entries=[("dist/app.bin", 6, D2)])
    bundle = {"root": root_doc(), "targets": main, "delegated": {"alpha": alpha_doc, "beta": beta_doc}}
    with pytest.raises(ValueError):
        walk_delegations(verified, bundle, keys, ["dist/app.bin"])

    loose_roles = [dict(roles[0], terminating=False), roles[1]]
    loose_main = targets_doc(entries=[("app.tar.gz", 10, D1)], delegations=loose_roles)
    loose = verify_targets(parse_metadata(loose_main, "targets"), trusted, keys)
    walked = walk_delegations(loose, {"root": root_doc(), "targets": loose_main, "delegated": {"alpha": alpha_doc, "beta": beta_doc}}, keys, ["dist/app.bin"])
    assert walked["state"] == "walked" and walked["stages"] == list(STAGES[:3])
    assert [item["role"] for item in walked["targets"]] == ["beta"]
    assert [item["name"] for item in walked["consulted"]] == ["alpha", "beta"]


def test_policy_freshness_and_strictness():
    keys = keymap("root-a", "root-b", "targets-a", "targets-b", *(DEL_A + DEL_B))
    anchors = (pair("root-a")[0],)
    main = targets_doc(
        entries=[("dist/app.bin", 6, D2)],
        delegations=[role_entry("wide", [pair(name)[0] for name in DEL_A], ["*"], threshold=1)],
    )
    wide_doc = targets_doc(signers=DEL_A, entries=[("dist/wide.bin", 2, D2)])
    bundle = {"root": root_doc(), "targets": main, "delegated": {"wide": wide_doc}}

    stale = run_resolution(bundle, keys, anchors, ["dist/wide.bin"], "relaxed", now=FUTURE)
    assert stale["state"] == "rejected" and stale["stage"] == "policy"
    assert stale["stages"] == list(STAGES[:4]) and stale["targets"] == []

    fresh = run_resolution(bundle, keys, anchors, ["dist/wide.bin"], "relaxed", now=FUTURE - 1)
    assert fresh["state"] == "resolved" and fresh["stages"] == list(STAGES)
    assert fresh["broad"] == ["wide"] and fresh["roles"] == ["wide"]

    denied = run_resolution(bundle, keys, anchors, ["dist/wide.bin"], "strict", now=FUTURE - 1)
    assert denied["state"] == "rejected" and denied["stage"] == "policy"

    rollback = {"root": root_doc(), "targets": targets_doc(entries=[("app.tar.gz", 10, D1)], version=1), "delegated": {}}
    old = run_resolution(rollback, keys, anchors, ["app.tar.gz"], "relaxed", now=0, floor=2)
    assert old["state"] == "rejected" and old["stage"] == "policy"

    with pytest.raises(ValueError):
        judge_policy({}, "loose")
    with pytest.raises(ValueError):
        run_resolution(bundle, keys, anchors, ["dist/wide.bin"], "loose", now=0)