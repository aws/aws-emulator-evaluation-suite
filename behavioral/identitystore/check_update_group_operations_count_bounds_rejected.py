"""update-group-operations-count-bounds-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-group-operations-count-bounds-rejected"
GROUP = "validation"
SERVICES = ["identitystore"]

# An identity-store user or group id: an optional store prefix, then a UUID.
_ID_SHAPE = r"(?:[0-9a-f]{10}-)?[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}"

def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; anything but the resource's own not-found code raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_instance(sso, arn: str, deadline_s: float) -> None:
    """Delete the Identity Center instance and wait until ListInstances no longer holds it."""
    sso.delete_instance(InstanceArn=arn)
    end = time.monotonic() + deadline_s
    while True:
        arns = {i["InstanceArn"] for p in sso.get_paginator("list_instances").paginate()
                for i in p["Instances"]}
        if arn not in arns:
            return
        if time.monotonic() > end:
            raise AssertionError(f"instance still listed {deadline_s}s after DeleteInstance")
        time.sleep(2)


def _fresh_store(ctx) -> str:
    """Create this check's own Identity Center instance and return its identity store id."""
    sso = ctx.client("sso-admin")
    name = ctx.unique_name("sim2real-idc-")
    # A just-deleted instance's service-linked role deletion refuses a new instance for a while.
    budget = ctx.time_left()
    give_up = time.monotonic() + max(5.0, min(120.0, (300.0 if budget is None else budget) - 200.0))
    while True:
        try:
            arn = sso.create_instance(
                Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["InstanceArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or time.monotonic() > give_up:
                raise
        time.sleep(2)
    ctx.on_cleanup(_teardown(lambda a=arn: _drop_instance(sso, a, 120.0), "ResourceNotFoundException"))
    assert re.fullmatch(r"arn:aws[a-z-]*:sso:::instance/(?:sso)?ins-[a-zA-Z0-9.-]{16}", arn), (
        f"InstanceArn shape: {arn!r}"
    )
    left = ctx.time_left()
    left = 300.0 if left is None else left
    end = time.monotonic() + max(10.0, min(180.0, left - 90.0))
    while True:
        desc = sso.describe_instance(InstanceArn=arn)
        if desc.get("Status") == "ACTIVE" and desc.get("IdentityStoreId"):
            store = desc["IdentityStoreId"]
            assert re.fullmatch(r"d-[0-9a-f]{10}", store), f"identity store id shape: {store!r}"
            return store
        if time.monotonic() > end:
            raise AssertionError(f"instance never became ACTIVE; last status {desc.get('Status')!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """UpdateGroup applies a request of 100 operations and refuses one of 101, and an empty
    list, with ValidationException, leaving the group unchanged by either refused request.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_UpdateGroup.html
    """
    store = _fresh_store(ctx)
    ids = ctx.client("identitystore", config=Config(parameter_validation=False))
    group_id = ids.create_group(IdentityStoreId=store, DisplayName=ctx.unique_name("sim2real-grp-"),
                                Description="initial text")["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=group_id: ids.delete_group(IdentityStoreId=store, GroupId=g),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_ID_SHAPE, group_id), f"GroupId shape: {group_id!r}"
    renamed = ctx.unique_name("sim2real-grp-renamed-")

    def ops(n: int, text: str, name: str) -> list[dict]:
        # Every description operation carries the same value, so the result is order-free.
        batch = [{"AttributePath": "description", "AttributeValue": text} for _ in range(n - 1)]
        return batch + [{"AttributePath": "displayName", "AttributeValue": name}]

    def update(operations):
        return ids.update_group(IdentityStoreId=store, GroupId=group_id, Operations=operations)

    def state() -> tuple:
        g = ids.describe_group(IdentityStoreId=store, GroupId=group_id)
        return g.get("Description"), g.get("DisplayName")

    hundred = ops(100, "batch text", renamed)
    assert len(hundred) == 100
    update(hundred)
    assert state() == ("batch text", renamed), f"after 100 operations the group reads {state()!r}"

    too_many = ops(101, "refused text", ctx.unique_name("sim2real-grp-refused-"))
    listed = ", ".join(
        f"AttributeOperation(attributePath={o['AttributePath']}, attributeValue={o['AttributeValue']})"
        for o in too_many
    )
    cases = (
        ("101", too_many,
         f"1 validation error detected: Value '[{listed}]' at 'operations' failed to satisfy "
         "constraint: Member must have length less than or equal to 100"),
        ("empty", [],
         "1 validation error detected: Value '[]' at 'operations' failed to satisfy constraint: "
         "Member must have length greater than or equal to 1"),
    )
    for label, operations, msg in cases:
        got = _refusal(lambda o=operations: update(o))
        assert got == ("ValidationException", msg), (
            f"{label} operations: expected ValidationException {msg[-120:]!r}, "
            f"got {got[0]!r} ...{got[1][-120:]!r}"
        )
        now = state()
        assert now == ("batch text", renamed), f"{label}: a refused update left the group as {now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
