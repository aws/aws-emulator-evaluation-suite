"""list-groups-filter-value-pattern-whitespace."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-groups-filter-value-pattern-whitespace"
GROUP = "validation"
SERVICES = ["identitystore"]
INSTANCE_ARN = re.compile(r"arn:aws(-[a-z]{1,5}){0,3}:sso:::instance/(sso)?ins-[a-zA-Z0-9-.]{16}")
STORE_ID = re.compile(
    r"(arn:aws[a-z-]*:identitystore::\d{12}:identitystore/)?"
    r"(d-[0-9a-f]{10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
)
RESOURCE_ID = re.compile(
    r"(arn:aws[a-z-]*:identitystore:::(user|group|membership)/)?([0-9a-f]{10}-|)"
    r"[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}"
)


def _shaped(value, pattern, what):
    """``value`` when it fullmatches the model pattern of ``what``; any other answer fails."""
    assert isinstance(value, str) and pattern.fullmatch(value), (
        f"{what} does not match its model pattern: {value!r}"
    )
    return value


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {out!r}")


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _own_store(ctx):
    """Create this check's own Identity Center instance and return its identity store id."""
    sso = ctx.client("sso-admin")
    arn = _create_instance(ctx, sso, ctx.unique_name("sim2real-idc-filter-"))["InstanceArn"]
    ctx.on_cleanup(lambda a=arn: _remove_instance(ctx, sso, a))
    _shaped(arn, INSTANCE_ARN, "CreateInstance InstanceArn")
    stop = time.monotonic() + _cap(ctx, 180.0)
    while True:
        desc = sso.describe_instance(InstanceArn=arn)
        if desc.get("Status") == "ACTIVE" and desc.get("IdentityStoreId"):
            return _shaped(desc["IdentityStoreId"], STORE_ID, "DescribeInstance IdentityStoreId")
        assert desc.get("Status") in ("CREATE_IN_PROGRESS", "ACTIVE"), (
            f"the new instance reached status {desc.get('Status')!r}"
        )
        assert time.monotonic() < stop, f"the new instance stayed {desc.get('Status')!r}"
        time.sleep(2)


def _create_instance(ctx, sso, name):
    """CreateInstance, retried while an earlier instance's service-linked role is being deleted."""
    stop, pause = time.monotonic() + _cap(ctx, 120.0), 2.0
    while True:
        try:
            return sso.create_instance(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or time.monotonic() > stop:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _remove_instance(ctx, sso, arn):
    """Delete the instance and wait until ListInstances no longer shows it."""
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + 45.0
    while True:
        pages = sso.get_paginator("list_instances").paginate()
        if not any(i.get("InstanceArn") == arn for pg in pages for i in pg.get("Instances", [])):
            return
        if time.monotonic() > stop:
            raise AssertionError("the instance was still listed 45 s after its deletion")
        time.sleep(2)


def _drop_group(ids, store, group_id):
    try:
        ids.delete_group(IdentityStoreId=store, GroupId=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control",
      "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """A ListGroups DisplayName filter value holding tab, space and ideographic space matches its
    group; a vertical tab or a zero-width space in the value is refused with ValidationException.
    """
    ids = ctx.client("identitystore")
    store = _own_store(ctx)

    label = ctx.unique_name("sim2real-fv-") + "\tnorth\u3000wing desk"
    grp = ids.create_group(IdentityStoreId=store, DisplayName=label, Description="sim2real")
    ctx.on_cleanup(lambda g=grp["GroupId"]: _drop_group(ids, store, g))
    _shaped(grp["GroupId"], RESOURCE_ID, "CreateGroup GroupId")
    other = ids.create_group(
        IdentityStoreId=store, DisplayName=ctx.unique_name("sim2real-fv-other-"),
        Description="sim2real",
    )
    ctx.on_cleanup(lambda g=other["GroupId"]: _drop_group(ids, store, g))
    _shaped(other["GroupId"], RESOURCE_ID, "CreateGroup GroupId")
    assert other["GroupId"] != grp["GroupId"], "two CreateGroup calls returned one GroupId"

    match = [{"AttributePath": "DisplayName", "AttributeValue": label}]
    stop = time.monotonic() + _cap(ctx, 30.0)
    while True:
        hits = [
            g["GroupId"]
            for pg in ids.get_paginator("list_groups").paginate(IdentityStoreId=store, Filters=match)
            for g in pg["Groups"]
        ]
        if hits or time.monotonic() > stop:
            break
        time.sleep(1)
    assert hits == [grp["GroupId"]], (
        f"the whitespace-bearing filter matched {len(hits)} group(s), expected only the one created"
    )

    bad = [{"AttributePath": "DisplayName", "AttributeValue": label + "\x0b"}]
    code, msg = _refusal(lambda: ids.list_groups(IdentityStoreId=store, Filters=bad))
    refused = (
        "1 validation error detected: Value at 'filters.1.member.attributeValue' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: "
        r"[\p{L}\p{M}\p{S}\p{N}\p{P}\p{Cf}\t\n\r " "\u00a0\u3000]+"
    )
    assert (code, msg) == ("ValidationException", refused), (
        f"a filter value holding a vertical tab gave {code!r} {msg!r}, "
        f"expected ValidationException {refused!r}"
    )

    # A format character (Unicode Cf) passes the first value check and is refused by a second.
    cf = [{"AttributePath": "DisplayName", "AttributeValue": label + "\u200b"}]
    code, msg = _refusal(lambda: ids.list_groups(IdentityStoreId=store, Filters=cf))
    second = (
        "1 validation error detected: Value at 'filters.1.attributeValue' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: "
        r"[\p{L}\p{M}\p{S}\p{N}\p{P}\t\n\r " "\u00a0\u3000]+"
    )
    assert (code, msg) == ("ValidationException", second), (
        f"a filter value ending in a zero-width space gave {code!r} {msg!r}, "
        f"expected ValidationException {second!r}"
    )

    found = ids.get_group_id(
        IdentityStoreId=store,
        AlternateIdentifier={"UniqueAttribute": {"AttributePath": "displayName",
                                                 "AttributeValue": label}},
    )["GroupId"]
    assert found == grp["GroupId"], "GetGroupId by the same display name returned another group"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
