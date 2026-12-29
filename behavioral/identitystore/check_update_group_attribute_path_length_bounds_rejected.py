"""update-group-attribute-path-length-bounds-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-group-attribute-path-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["identitystore"]

# An identity-store user or group id: an optional store prefix, then a UUID.
_ID_SHAPE = r"(?:[0-9a-f]{10}-)?[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}"

_EMPTY_MSG = (
    "2 validation errors detected: Value '' at 'operations.1.member.attributePath' failed to "
    "satisfy constraint: Member must satisfy regular expression pattern: "
    "(?:\\p{L}+:\\p{L}+:\\p{L}+(?:\\.\\p{L}+){0,3}|\\p{L}+(?:\\.\\p{L}+){0,2}); "
    "Value '' at 'operations.1.member.attributePath' failed to satisfy constraint: Member must "
    "have length greater than or equal to 1"
)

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
    """UpdateGroup refuses a 256-character or empty AttributePath on its length and pattern, and a
    255-letter one on the group schema, each with ValidationException and the group unchanged, while
    a description update applies; no 255-character path names a group attribute to be accepted.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_AttributeOperation.html
    """
    store = _fresh_store(ctx)
    ids = ctx.client("identitystore", config=Config(parameter_validation=False))
    group_id = ids.create_group(IdentityStoreId=store, DisplayName=ctx.unique_name("sim2real-grp-"),
                                Description="initial text")["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=group_id: ids.delete_group(IdentityStoreId=store, GroupId=g),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_ID_SHAPE, group_id), f"GroupId shape: {group_id!r}"

    def update(path: str, value: str):
        return ids.update_group(IdentityStoreId=store, GroupId=group_id,
                                Operations=[{"AttributePath": path, "AttributeValue": value}])

    update("description", "applied text")
    seen = ids.describe_group(IdentityStoreId=store, GroupId=group_id).get("Description")
    assert seen == "applied text", f"description after a valid update: {seen!r}"

    at_limit, over = "d" * 255, "d" * 256
    cases = (
        # 255 letters pass the length and pattern constraints and reach the schema lookup.
        ("at-limit", at_limit, f"Invalid Attribute Path: {at_limit} does not support in schema"),
        ("over", over,
         f"1 validation error detected: Value '{over}' at 'operations.1.member.attributePath' "
         "failed to satisfy constraint: Member must have length less than or equal to 255"),
        ("empty", "", _EMPTY_MSG),
    )
    for label, path, msg in cases:
        got = _refusal(lambda p=path: update(p, "refused text"))
        assert got == ("ValidationException", msg), (
            f"{label} ({len(path)} chars): expected ValidationException {msg!r}, got {got!r}"
        )
        after = ids.describe_group(IdentityStoreId=store, GroupId=group_id).get("Description")
        assert after == "applied text", f"{label}: a refused update changed the description to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
