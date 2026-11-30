"""batch-put-profile-object-rejects-a-repeated-item-id."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-profile-object-rejects-a-repeated-item-id"
GROUP = "profile-objects"
SERVICES = ["customer-profiles"]

_TYPE = "Visits"


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the batch was expected to be refused, but it returned {answer!r}")


def _teardown(undo, *gone_codes):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _visit(member: str, visit: str) -> str:
    return json.dumps({"member": member, "visit": visit, "store": "north"})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchPutProfileObject refuses a whole batch in which two items share an Id and stores none of
    it; a batch of two visits under distinct Ids stores exactly those two on one profile.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-cp-batchid-")
    member = ctx.unique_name("sim2real-mbr-")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=2, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))
    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=_TYPE,
        Description="store visits keyed by member",
        AllowProfileCreation=True,
        Fields={
            "member": {"Source": "_source.member", "Target": "_profile.AccountNumber", "ContentType": "STRING"},
            "visit": {"Source": "_source.visit", "Target": "_profile.Attributes.visit", "ContentType": "STRING"},
        },
        Keys={
            "byMember": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["member"]}],
            "byVisit": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["visit"]}],
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=_TYPE),
            "ResourceNotFoundException",
        )
    )

    repeated = [
        {"Id": "visit-a", "Object": _visit(member, "V-3")},
        {"Id": "visit-a", "Object": _visit(member, "V-4")},
    ]
    got = _refusal(lambda: cp.batch_put_profile_object(DomainName=domain, ObjectTypeName=_TYPE, Items=repeated))
    assert got == ("BadRequestException", "Id visit-a is duplicated in request"), (
        f"a batch repeating one item Id answered {got!r}"
    )
    distinct = [
        {"Id": "visit-a", "Object": _visit(member, "V-1")},
        {"Id": "visit-b", "Object": _visit(member, "V-2")},
    ]
    # A just-defined type can briefly report every item Failed; a re-put of the same visit is an upsert.
    for attempt in range(8):
        answer = cp.batch_put_profile_object(DomainName=domain, ObjectTypeName=_TYPE, Items=distinct)
        if not answer.get("Failed"):
            break
        time.sleep(min(2 * 2**attempt, 8))
    assert answer.get("Failed", []) == [], f"items with distinct Ids failed: {answer.get('Failed')!r}"
    keys = {i["Id"]: i["ProfileObjectUniqueKey"] for i in answer["Successful"]}
    assert set(keys) == {"visit-a", "visit-b"}, f"the accepted batch reported Ids {sorted(keys)!r}"

    deadline = time.monotonic() + 60
    while True:
        found = cp.search_profiles(DomainName=domain, KeyName="_account", Values=[member])["Items"]
        if found:
            break
        if time.monotonic() > deadline:
            raise AssertionError("no profile for the member appeared within 60s of the accepted batch")
        time.sleep(2)
    assert len(found) == 1, f"the two visits of one member landed on {len(found)} profiles"
    deadline = time.monotonic() + 60
    while True:
        stored = cp.list_profile_objects(
            DomainName=domain, ObjectTypeName=_TYPE, ProfileId=found[0]["ProfileId"]
        )["Items"]
        landed = {json.loads(o["Object"])["visit"] for o in stored}
        if {"V-1", "V-2"} <= landed or time.monotonic() > deadline:
            break
        time.sleep(2)
    visits = sorted(json.loads(o["Object"])["visit"] for o in stored)
    assert visits == ["V-1", "V-2"], f"the member's profile holds visits {visits!r}, not exactly the accepted two"
    assert {o["ProfileObjectUniqueKey"] for o in stored} == set(keys.values()), (
        "the stored objects' unique keys differ from those the batch answer reported"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
