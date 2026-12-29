"""get-group-id-attribute-path-four-segments-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-group-id-attribute-path-four-segments-rejected"
GROUP = "validation"
SERVICES = ["identitystore"]

_STORE_ID = r"d-[0-9a-f]{10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_RESOURCE_ID = r"([0-9a-f]{10}-|)[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}"

def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _remove_instance(sso, arn, budget_s=240.0):
    """Delete the instance, then wait until ListInstances no longer holds it."""
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        listed = [i["InstanceArn"] for page in sso.get_paginator("list_instances").paginate()
                  for i in page.get("Instances", [])]
        if arn not in listed:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted instance is still listed after {budget_s}s")
        time.sleep(2)


def _own_store(ctx):
    """A fresh account instance of IAM Identity Center, deleted at the end; its identity store id."""
    sso = ctx.client("sso-admin")
    name = ctx.unique_name("sim2real-idc-")
    pause = 2.0
    for attempt in range(1, 11):
        try:
            arn = sso.create_instance(
                Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}]
            )["InstanceArn"]
            break
        except ClientError as exc:
            # A just-deleted instance's service-linked role is removed in the background, and
            # CreateInstance answers ConflictException until that finishes.
            left = ctx.time_left()
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 10 or (
                left is not None and left < 120.0
            ):
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    ctx.on_cleanup(lambda a=arn: _remove_instance(sso, a))
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(5.0, min(180.0, left - 90.0)))
    while True:
        desc = sso.describe_instance(InstanceArn=arn)
        if desc.get("Status") == "ACTIVE" and desc.get("IdentityStoreId"):
            store = desc["IdentityStoreId"]
            assert re.fullmatch(_STORE_ID, store), f"the instance's IdentityStoreId {store!r} is not d-<10 hex> or a UUID"
            return store
        if time.monotonic() > deadline:
            raise AssertionError(f"the new instance reads {desc.get('Status')!r}, never ACTIVE")
        time.sleep(2)


def _resolve_group(ids, store, title, budget_s=60.0):
    """GetGroupId by displayName, retried while a just-created group is not yet resolvable."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    for _ in range(10):
        try:
            return ids.get_group_id(
                IdentityStoreId=store,
                AlternateIdentifier={
                    "UniqueAttribute": {"AttributePath": "displayName", "AttributeValue": title}
                },
            )["GroupId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or (
                time.monotonic() > deadline
            ):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"GetGroupId by displayName never resolved the group within {budget_s}s")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """GetGroupId refuses a colon-free AttributePath of four dotted segments, which its pattern
    rejects, with its pattern message, while displayName resolves the group and a three-segment path
    passes the pattern to be refused as not a unique attribute.
    """
    store = _own_store(ctx)
    ids = ctx.client("identitystore")

    title = ctx.unique_name("sim2real-grp-")
    group = ids.create_group(IdentityStoreId=store, DisplayName=title)["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=group: ids.delete_group(IdentityStoreId=store, GroupId=g),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_RESOURCE_ID, group), f"CreateGroup returned GroupId {group!r}, not an identity store resource id"

    def by_path(path):
        return ids.get_group_id(
            IdentityStoreId=store,
            AlternateIdentifier={"UniqueAttribute": {"AttributePath": path, "AttributeValue": title}},
        )

    found = _resolve_group(ids, store, title)
    assert found == group, "GetGroupId by displayName resolved a different group than the one created"

    deep = "displayName.value.text.raw"
    got = _refusal(lambda: by_path(deep))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{deep}' at "
        "'alternateIdentifier.uniqueAttribute.attributePath' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: "
        "(?:\\p{L}+:\\p{L}+:\\p{L}+(?:\\.\\p{L}+){0,3}|\\p{L}+(?:\\.\\p{L}+){0,2})",
    )
    assert got == expected, f"AttributePath {deep!r} was refused with {got!r}, expected {expected!r}"

    three = "displayName.value.text"
    semantic = _refusal(lambda: by_path(three))
    # Three segments satisfy the pattern, so the refusal moves past it to the attribute itself.
    assert semantic == ("ValidationException", f"The attribute {three} is not a unique attribute"), (
        f"AttributePath {three!r}, which the pattern allows, answered {semantic!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
