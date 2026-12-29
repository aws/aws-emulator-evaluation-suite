"""batch-put-profile-object-mixed-refusals-answer-per-item-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-profile-object-mixed-refusals-answer-per-item-rejected"
GROUP = "data-plane"
SERVICES = ["customer-profiles"]

_TYPE = "ServiceTicket"
_MEMBER_KEY = "memberNo"
_TICKET_KEY = "ticketNo"
_MISSING_KEY = "The UNIQUE key or PROFILE key does not exist in the profile object"
# The body of t-b stops inside its object, so the parser reports the input ending early.
_BAD_JSON = "Unexpected end-of-input within/between Object entries"
_PROFILE_ID = re.compile(r"[0-9a-f]{32}")
# A service-minted unique key is 32 bytes, base64-encoded.
_OBJECT_KEY = re.compile(r"[A-Za-z0-9+/]{43}=")


def _shape(value) -> str:
    """Length and character classes of a value, so a failure never prints the identifier itself."""
    if not isinstance(value, str):
        return type(value).__name__
    classes = sorted(
        {"lower" if c.islower() else "upper" if c.isupper() else "digit" if c.isdigit() else c for c in value}
    )
    return f"{len(value)} chars of {classes}"


def _unique_keys(answer: dict) -> dict:
    """Id -> ProfileObjectUniqueKey of every accepted entry, each checked for the service-minted form."""
    keys = {}
    for item in answer.get("Successful", []):
        key = item.get("ProfileObjectUniqueKey")
        assert isinstance(key, str) and _OBJECT_KEY.fullmatch(key), (
            f"entry {item.get('Id')!r} was accepted with a unique key of shape {_shape(key)}"
        )
        keys[item["Id"]] = key
    return keys


def _profile_id(found: list, eid: str) -> str:
    """The first resolved profile's id, checked for the service-minted 32-hex-digit form."""
    pid = found[0].get("ProfileId")
    assert isinstance(pid, str) and _PROFILE_ID.fullmatch(pid), (
        f"profile of {eid} has an id of shape {_shape(pid)}, not 32 lowercase hex digits"
    )
    return pid


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any refusal other than the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ticket(member: str | None, ticket: str | None, note: str) -> str:
    body = {"note": note}
    if member is not None:
        body["member"] = member
    if ticket is not None:
        body["ticket"] = ticket
    return json.dumps(body)


def _put_once_type_is_visible(cp, domain: str, items: list) -> dict:
    """Send ``items``; a new object type reaches the batch path eventually, so retry while unseen."""
    unseen = f"The ObjectTypeName {_TYPE} is not found in the domain"
    delay = 1.0
    for _ in range(10):
        answer = cp.batch_put_profile_object(DomainName=domain, ObjectTypeName=_TYPE, Items=items)
        failed = answer.get("Failed", [])
        if answer.get("Successful") or not failed or any(f.get("Message") != unseen for f in failed):
            return answer
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"object type {_TYPE!r} stayed unknown to BatchPutProfileObject: {answer!r}")


def _profiles_for(cp, domain: str, member: str) -> list:
    return cp.search_profiles(DomainName=domain, KeyName=_MEMBER_KEY, Values=[member]).get("Items", [])


def _first_profiles(cp, domain: str, member: str, budget_s: float):
    """``(seconds, profiles)`` once ``member`` resolves to a profile; raises when it never does."""
    start = time.monotonic()
    while True:
        found = _profiles_for(cp, domain, member)
        if found:
            return time.monotonic() - start, found
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"no profile resolved for an accepted entry within {budget_s:.0f}s")
        time.sleep(1.0)


def _list_objects(cp, domain: str, profile_id: str) -> list:
    """Every object of the type on one profile, following NextToken to the end."""
    objs: list = []
    token = None
    while True:
        extra = {"NextToken": token} if token else {}
        page = cp.list_profile_objects(DomainName=domain, ObjectTypeName=_TYPE, ProfileId=profile_id, **extra)
        objs += page.get("Items", [])
        token = page.get("NextToken")
        if not token:
            return objs


def _objects_of(cp, domain: str, profile_id: str, budget_s: float) -> list:
    """The profile's objects once at least one is listed; a new object is listed eventually."""
    deadline = time.monotonic() + budget_s
    while True:
        objs = _list_objects(cp, domain, profile_id)
        if objs:
            return objs
        if time.monotonic() > deadline:
            raise AssertionError(f"no object listed on an accepted entry's profile within {budget_s:.0f}s")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch mixing malformed JSON and a keyless object answers each refused entry under its own Id
    with its own Code and Message, wherever it sits; accepted neighbours are stored and refused
    entries leave no profile until resent valid.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-cp-mixed-")
    run_tag = ctx.unique_name("m")
    members = {i: f"{run_tag}-mem-{i}" for i in ("a", "b", "c", "d")}
    tickets = {i: f"{run_tag}-tkt-{i}" for i in ("a", "b", "c", "d")}

    cp.create_domain(DomainName=domain, DefaultExpirationDays=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda d=domain: cp.delete_domain(DomainName=d), "ResourceNotFoundException"))

    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=_TYPE,
        Description="sim2real service tickets",
        AllowProfileCreation=True,
        Fields={
            "member": {"Source": "_source.member", "Target": "_profile.AccountNumber", "ContentType": "STRING"},
            "ticket": {"Source": "_source.ticket", "Target": "_profile.Attributes.ticket", "ContentType": "STRING"},
            "note": {"Source": "_source.note", "Target": "_profile.Attributes.note", "ContentType": "STRING"},
        },
        Keys={
            _MEMBER_KEY: [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["member"]}],
            _TICKET_KEY: [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["ticket"]}],
        },
    )

    # Refused entries sit first and fourth, so a reply matched by position cannot pass.
    first = [
        {"Id": "t-b", "Object": '{"member": "' + members["b"] + '", "ticket": '},
        {"Id": "t-a", "Object": _ticket(members["a"], tickets["a"], "first")},
        {"Id": "t-c", "Object": _ticket(members["c"], tickets["c"], "third")},
        {"Id": "t-d", "Object": _ticket(members["d"], None, "keyless")},
    ]
    resp = _put_once_type_is_visible(cp, domain, first)
    accepted = _unique_keys(resp)
    refused = sorted((f["Id"], f["Code"], f.get("Message")) for f in resp.get("Failed", []))
    assert sorted(accepted) == ["t-a", "t-c"], f"Successful should hold t-a and t-c, got {sorted(accepted)!r}"
    assert refused == [("t-b", 400, _BAD_JSON), ("t-d", 400, _MISSING_KEY)], (
        f"Failed should hold t-b (malformed JSON) and t-d (no UNIQUE key) with their reasons, got {refused!r}"
    )
    assert accepted["t-a"] != accepted["t-c"], "the two accepted entries were given one unique key"

    left = ctx.time_left()
    left = 600.0 if left is None else left
    latency, found_a = _first_profiles(cp, domain, members["a"], max(30.0, min(120.0, left - 120.0)))
    _, found_c = _first_profiles(cp, domain, members["c"], max(30.0, min(120.0, left - 120.0)))
    for eid, found in (("t-a", found_a), ("t-c", found_c)):
        assert len(found) == 1, f"entry {eid} should resolve to one profile, got {len(found)}"
        objs = _objects_of(cp, domain, _profile_id(found, eid), 60.0)
        assert [o["ProfileObjectUniqueKey"] for o in objs] == [accepted[eid]], (
            f"profile of {eid} should hold exactly its accepted object, got {len(objs)} object(s)"
        )

    # The refused entries name members of their own: neither may surface as a profile.
    window = max(10.0, 3.0 * latency)
    deadline = time.monotonic() + window
    stray: list = []
    while True:
        stray += _profiles_for(cp, domain, members["b"]) + _profiles_for(cp, domain, members["d"])
        if stray or time.monotonic() >= deadline:
            break
        time.sleep(1.0)
    assert stray == [], f"a refused entry still produced {len(stray)} profile(s)"

    # The same Ids resent well formed and keyed are accepted and stored.
    resent = cp.batch_put_profile_object(
        DomainName=domain,
        ObjectTypeName=_TYPE,
        Items=[
            {"Id": "t-b", "Object": _ticket(members["b"], tickets["b"], "second")},
            {"Id": "t-d", "Object": _ticket(members["d"], tickets["d"], "fourth")},
        ],
    )
    assert resent.get("Failed", []) == [], f"the corrected entries were refused: {resent.get('Failed')!r}"
    fixed = _unique_keys(resent)
    assert sorted(fixed) == ["t-b", "t-d"], f"Successful should hold t-b and t-d, got {sorted(fixed)!r}"
    assert fixed["t-b"] != fixed["t-d"], "the two resent entries were given one unique key"
    assert not set(fixed.values()) & set(accepted.values()), "a resent entry reused an earlier entry's unique key"
    for eid, mem in (("t-b", members["b"]), ("t-d", members["d"])):
        _, found = _first_profiles(cp, domain, mem, max(30.0, min(120.0, left - 60.0)))
        assert len(found) == 1, f"resent {eid} should resolve to one profile, got {len(found)}"
        objs = _objects_of(cp, domain, _profile_id(found, eid), 60.0)
        assert [o["ProfileObjectUniqueKey"] for o in objs] == [fixed[eid]], (
            f"profile of resent {eid} should hold exactly its object, got {len(objs)} object(s)"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
