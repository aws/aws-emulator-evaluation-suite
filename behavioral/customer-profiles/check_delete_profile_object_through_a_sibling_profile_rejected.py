"""delete-profile-object-through-a-sibling-profile-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-profile-object-through-a-sibling-profile-rejected"
GROUP = "profile-objects"
SERVICES = ["customer-profiles"]

_TYPE = "StoreVisit"
_ID = re.compile(r"[a-f0-9]{32}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _keys(cp, domain: str, profile_id: str) -> set[str]:
    out: set[str] = set()
    token = None
    while True:
        kw = {"NextToken": token} if token else {}
        page = cp.list_profile_objects(
            DomainName=domain, ObjectTypeName=_TYPE, ProfileId=profile_id, MaxResults=100, **kw
        )
        out |= {item["ProfileObjectUniqueKey"] for item in page.get("Items", [])}
        token = page.get("NextToken")
        if not token:
            return out


def _held(cp, domain: str, profile_id: str, want: set[str], reads: int = 4) -> list[set[str]]:
    """Read the profile's object keys ``reads`` times, 3 s apart; return each read that differs."""
    drift = []
    for i in range(reads):
        if i:
            time.sleep(3)
        got = _keys(cp, domain, profile_id)
        if got != want:
            drift.append(got)
    return drift


def _wait_keys(ctx, cp, domain: str, profile_id: str, want: set[str]) -> set[str]:
    """Poll the profile's object keys until they equal ``want``; return the last read."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while True:
        got = _keys(cp, domain, profile_id)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteProfileObject naming one profile's object under a sibling profile's id is refused with
    ResourceNotFoundException and the object stays on its owner; the owner's delete then removes it.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-cp-sib-")
    owner_acct = ctx.unique_name("own-")
    sibling_acct = ctx.unique_name("sib-")
    visit_ref = ctx.unique_name("visit-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=_TYPE,
        Description="store visits matched to a profile by account number",
        AllowProfileCreation=False,
        Fields={
            "acct": {"Source": "_source.acct", "Target": "_profile.AccountNumber", "ContentType": "STRING"},
            "ref": {"Source": "_source.ref", "Target": "_profile.Attributes.visit_ref", "ContentType": "STRING"},
        },
        Keys={
            "visitRef": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["ref"]}],
            "_account": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["acct"]}],
        },
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=_TYPE),
        "ResourceNotFoundException",
    ))

    owner = cp.create_profile(DomainName=domain, AccountNumber=owner_acct, FirstName="Jane")["ProfileId"]
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile(DomainName=domain, ProfileId=owner), "ResourceNotFoundException"
    ))
    assert isinstance(owner, str) and _ID.fullmatch(owner), "CreateProfile returned an id outside [a-f0-9]{32}"
    sibling = cp.create_profile(DomainName=domain, AccountNumber=sibling_acct, FirstName="John")["ProfileId"]
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile(DomainName=domain, ProfileId=sibling), "ResourceNotFoundException"
    ))
    assert isinstance(sibling, str) and _ID.fullmatch(sibling), "CreateProfile returned an id outside [a-f0-9]{32}"
    assert owner != sibling, f"two profiles share one id {owner!r}"

    key = cp.put_profile_object(
        DomainName=domain, ObjectTypeName=_TYPE, Object=json.dumps({"acct": owner_acct, "ref": visit_ref})
    )["ProfileObjectUniqueKey"]
    assert isinstance(key, str) and 1 <= len(key) <= 255, f"PutProfileObject returned key {key!r}, not 1-255 chars"

    owned = _wait_keys(ctx, cp, domain, owner, {key})
    assert owned == {key}, f"the owner lists object keys {sorted(owned)!r}, expected exactly its one object"
    assert _keys(cp, domain, sibling) == set(), "the sibling profile lists an object it was never given"

    got = _refusal(lambda: cp.delete_profile_object(
        DomainName=domain, ObjectTypeName=_TYPE, ProfileId=sibling, ProfileObjectUniqueKey=key
    ))
    assert got == ("ResourceNotFoundException", "Profile object is not found in the system"), (
        f"deleting the owner's object through the sibling's id answered {got!r}"
    )

    drift = _held(cp, domain, owner, {key})
    assert not drift, f"after the refused delete the owner's reads drifted to {drift!r}, expected its object kept"

    done = cp.delete_profile_object(
        DomainName=domain, ObjectTypeName=_TYPE, ProfileId=owner, ProfileObjectUniqueKey=key
    )
    assert done.get("Message") == "OK", f"the owner's delete answered {done!r}"
    gone = _wait_keys(ctx, cp, domain, owner, set())
    assert gone == set(), f"after the owner's delete the owner still lists {sorted(gone)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
