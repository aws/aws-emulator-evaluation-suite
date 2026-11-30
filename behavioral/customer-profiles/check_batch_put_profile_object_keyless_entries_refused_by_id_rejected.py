"""batch-put-profile-object-keyless-entries-refused-by-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-profile-object-keyless-entries-refused-by-id-rejected"
GROUP = "data-plane"
SERVICES = ["customer-profiles"]

_GONE = "ResourceNotFoundException"
_NO_KEY = "The UNIQUE key or PROFILE key does not exist in the profile object"
_PROFILE_ID = re.compile(r"[a-f0-9]{32}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _batch_after_type_lands(cp, domain: str, otype: str, items: list) -> dict:
    """Send ``items`` until the batch path sees the new ``otype``; a new type propagates eventually."""
    not_yet = f"The ObjectTypeName {otype} is not found in the domain"
    for attempt in range(10):
        answer = cp.batch_put_profile_object(DomainName=domain, ObjectTypeName=otype, Items=items)
        refused = answer.get("Failed", [])
        if answer.get("Successful") or not refused or any(f.get("Message") != not_yet for f in refused):
            return answer
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"type {otype!r} never became visible to the batch call: {answer!r}")


def _search(cp, domain: str, value: str, key: str = "memberRef") -> list:
    """Profiles resolved by one value of the object type's ``key``."""
    return cp.search_profiles(DomainName=domain, KeyName=key, Values=[value]).get("Items", [])


def _wait_profile(cp, domain: str, value: str, key: str = "memberRef", budget_s: float = 90.0):
    """``(seconds, profiles)`` once ``value`` of ``key`` resolves to at least one profile."""
    start = time.monotonic()
    while True:
        hits = _search(cp, domain, value, key)
        if hits:
            return time.monotonic() - start, hits
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"{key} {value!r} resolved no profile within {budget_s}s")
        time.sleep(2)


def _seen_over(observe, latency_s: float, floor_s: float = 10.0) -> list:
    """What ``observe()`` returned across ``max(floor_s, 3 * latency_s)`` seconds."""
    stop = time.monotonic() + max(floor_s, 3 * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= stop:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a mixed batch each entry lacking its UNIQUE or PROFILE key is reported in Failed under its
    own Id with code 400, interleaved accepted entries persist under their reported keys, and no
    profile resolves by a key value a refused entry carried until that entry is resent whole.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-cpvs-")
    otype = "ClinicVisit"

    cp.create_domain(DomainName=domain, DefaultExpirationDays=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), _GONE))
    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=otype,
        Description="clinic visits",
        AllowProfileCreation=True,
        Fields={
            "member": {"ContentType": "STRING", "Source": "_source.member",
                       "Target": "_profile.AccountNumber"},
            "visit": {"ContentType": "STRING", "Source": "_source.visit"},
        },
        Keys={
            "memberRef": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["member"]}],
            "visitRef": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["visit"]}],
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=otype), _GONE))

    m = {k: ctx.unique_name(f"sim2real-m{k}-") for k in ("a", "b", "c")}
    entries = {
        "v-a": {"member": m["a"], "visit": "visit-a"},
        "v-b": {"member": m["b"]},
        "v-c": {"member": m["c"], "visit": "visit-c"},
        "v-d": {"visit": "visit-d"},
        "v-e": ["visit-e"],
    }
    resp = _batch_after_type_lands(
        cp, domain, otype, [{"Id": eid, "Object": json.dumps(body)} for eid, body in entries.items()]
    )

    ok_ids = [i["Id"] for i in resp["Successful"]]
    bad = [(f["Id"], f["Code"], f.get("Message")) for f in resp["Failed"]]
    assert sorted(ok_ids) == ["v-a", "v-c"], f"Successful should be v-a and v-c, got {ok_ids!r}"
    assert sorted(bad) == [("v-b", 400, _NO_KEY), ("v-d", 400, _NO_KEY), ("v-e", 400, _NO_KEY)], (
        f"Failed should hold v-b, v-d and v-e, each 400 with {_NO_KEY!r}, got {bad!r}"
    )
    keys = {i["Id"]: i["ProfileObjectUniqueKey"] for i in resp["Successful"]}
    for eid, key in keys.items():
        assert isinstance(key, str) and 1 <= len(key) <= 255 and key not in (eid, entries[eid]["visit"]), (
            f"accepted {eid} should carry a generated 1-255 character unique key, got {key!r}"
        )
    assert keys["v-a"] != keys["v-c"], f"two accepted entries share one unique key: {keys!r}"

    latency = 0.0
    for eid, member in (("v-a", m["a"]), ("v-c", m["c"])):
        took, hits = _wait_profile(cp, domain, member)
        latency = max(latency, took)
        assert [p.get("AccountNumber") for p in hits] == [member], (
            f"accepted {eid} should resolve one profile for its member, got {len(hits)}"
        )
        pid = hits[0].get("ProfileId")
        assert isinstance(pid, str) and _PROFILE_ID.fullmatch(pid), (
            f"accepted {eid} should resolve a profile with a 32-hex-digit ProfileId, got {pid!r}"
        )
        took, by_visit = _wait_profile(cp, domain, entries[eid]["visit"], key="visitRef")
        latency = max(latency, took)
        assert [p.get("ProfileId") for p in by_visit] == [pid], (
            f"accepted {eid} should resolve the same profile by its visit, got {len(by_visit)}"
        )
        objs = cp.list_profile_objects(DomainName=domain, ObjectTypeName=otype, ProfileId=pid)["Items"]
        assert [o["ProfileObjectUniqueKey"] for o in objs] == [keys[eid]], (
            f"accepted {eid} should store one object under its reported key, got {len(objs)}"
        )

    stray = _seen_over(
        lambda: _search(cp, domain, m["b"]) + _search(cp, domain, "visit-d", key="visitRef"), latency
    )
    assert stray == [], f"refused v-b or v-d still produced {len(stray)} profile(s): {stray!r}"

    fixed = cp.batch_put_profile_object(
        DomainName=domain, ObjectTypeName=otype,
        Items=[{"Id": "v-b", "Object": json.dumps({"member": m["b"], "visit": "visit-b"})}],
    )
    assert fixed.get("Failed", []) == [] and [i["Id"] for i in fixed["Successful"]] == ["v-b"], (
        f"v-b with its UNIQUE key added should be accepted, got {fixed!r}"
    )
    _, hits = _wait_profile(cp, domain, m["b"])
    objs = cp.list_profile_objects(
        DomainName=domain, ObjectTypeName=otype, ProfileId=hits[0]["ProfileId"])["Items"]
    visits = [json.loads(o["Object"]).get("visit") for o in objs]
    assert visits == ["visit-b"], f"the resent v-b should store its visit alone, got {visits!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
