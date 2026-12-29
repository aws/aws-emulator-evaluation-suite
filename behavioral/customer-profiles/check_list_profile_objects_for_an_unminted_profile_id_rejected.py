"""list-profile-objects-for-an-unminted-profile-id-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-profile-objects-for-an-unminted-profile-id-rejected"
GROUP = "profile-objects"
SERVICES = ["customer-profiles"]

_TYPE = "ParcelScan"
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


def _listed(cp, domain: str, profile_id: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    token = None
    while True:
        kw = {"NextToken": token} if token else {}
        page = cp.list_profile_objects(
            DomainName=domain, ObjectTypeName=_TYPE, ProfileId=profile_id, MaxResults=100, **kw
        )
        out.update({item["ProfileObjectUniqueKey"]: item for item in page.get("Items", [])})
        token = page.get("NextToken")
        if not token:
            return out


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListProfileObjects for a well-formed profile id the domain never minted is refused with
    ResourceNotFoundException, while the same request for the domain's own profile lists its object.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-cp-unm-")
    acct = ctx.unique_name("acct-")
    scan_ref = ctx.unique_name("scan-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=_TYPE,
        Description="parcel scans matched to a profile by account number",
        AllowProfileCreation=False,
        Fields={
            "acct": {"Source": "_source.acct", "Target": "_profile.AccountNumber", "ContentType": "STRING"},
            "scan": {"Source": "_source.scan", "Target": "_profile.Attributes.last_scan", "ContentType": "STRING"},
        },
        Keys={
            "scanRef": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["scan"]}],
            "_account": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["acct"]}],
        },
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=_TYPE),
        "ResourceNotFoundException",
    ))

    profile = cp.create_profile(DomainName=domain, AccountNumber=acct, LastName="Rivera")["ProfileId"]
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile(DomainName=domain, ProfileId=profile), "ResourceNotFoundException"
    ))
    assert isinstance(profile, str) and _ID.fullmatch(profile), "CreateProfile returned an id outside [a-f0-9]{32}"
    body = json.dumps({"acct": acct, "scan": scan_ref})
    key = cp.put_profile_object(DomainName=domain, ObjectTypeName=_TYPE, Object=body)["ProfileObjectUniqueKey"]
    assert isinstance(key, str) and 1 <= len(key) <= 255, f"PutProfileObject returned key {key!r}, not 1-255 chars"

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while True:
        listed = _listed(cp, domain, profile)
        if key in listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert set(listed) == {key}, f"the domain's profile lists keys {sorted(listed)!r}, expected its one object"
    assert json.loads(listed[key]["Object"]) == {"acct": acct, "scan": scan_ref}, (
        f"the listed object body is {listed[key]['Object']!r}, expected the one that was put"
    )

    unminted = uuid.uuid4().hex
    assert unminted != profile, "a random id collided with the domain's profile"
    got = _refusal(lambda: cp.list_profile_objects(
        DomainName=domain, ObjectTypeName=_TYPE, ProfileId=unminted
    ))
    assert got == ("ResourceNotFoundException", f"Profile {unminted} is not found"), (
        f"listing objects for a profile id the domain never minted answered {got!r}"
    )

    again = _listed(cp, domain, profile)
    assert set(again) == {key}, f"after the refusal the domain's profile lists {sorted(again)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
