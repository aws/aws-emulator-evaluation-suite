"""deploy-route53-cidrcollection-name-change-replaces-the-collection."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53-cidrcollection-name-change-replaces-the-collection"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]

def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)

def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")

def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)

def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)

def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]

def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}

def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]

def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]

def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_LOCATION = ("edge-west", "198.51.100.0/24")


def _collection_template(collection_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Ranges": {"Type": "AWS::Route53::CidrCollection", "Properties": {
            "Name": collection_name,
            "Locations": [{"LocationName": _LOCATION[0], "CidrList": [_LOCATION[1]]}],
        }}},
        "Outputs": {
            "RangesRef": {"Value": {"Ref": "Ranges"}},
            "RangesId": {"Value": {"Fn::GetAtt": ["Ranges", "Id"]}},
            "RangesArn": {"Value": {"Fn::GetAtt": ["Ranges", "Arn"]}},
        },
    })


def _collections_named(route53, *names):
    """{name: (Id, Arn)} for each listed collection whose name is one of ``names``."""
    return {c["Name"]: (c["Id"], c["Arn"])
            for c in paginate(route53, "list_cidr_collections", "CidrCollections")
            if c["Name"] in names}


def _blocks(route53, collection_id):
    rows = paginate(route53, "list_cidr_blocks", "CidrBlocks", CollectionId=collection_id)
    return sorted((b["LocationName"], b["CidrBlock"]) for b in rows)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming a CloudFormation CIDR collection replaces it: Name is create-only.

    The update mints a new collection id carrying the locations, and the old collection is deleted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-route53-cidrcollection.html
    """
    cf = ctx.client("cloudformation")
    route53 = ctx.client("route53")
    stack = ctx.unique_name("sim2real-xsvc-r53cidr-mv-")
    first = ctx.unique_name("sim2real-xsvc-cidr-a-")
    second = ctx.unique_name("sim2real-xsvc-cidr-b-")

    stack_id = create_stack(ctx, cf, stack, _collection_template(first))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = stack_outputs(cf, stack_id)
    listed = until(lambda: _collections_named(route53, first), lambda r: first in r)
    old_id, old_arn = listed[first]
    assert (before["RangesRef"], before["RangesId"], before["RangesArn"]) == (
        old_id, old_id, old_arn), f"outputs {before!r}, ListCidrCollections {listed!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_collection_template(second))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"rename update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = stack_outputs(cf, stack_id)
    new_id = after["RangesRef"]
    assert new_id != old_id, f"the renamed collection kept its id {old_id!r}"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Ranges"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert (physical, after["RangesId"]) == (new_id, new_id), (
        f"physical id {physical!r} and GetAtt Id {after['RangesId']!r}, Ref {new_id!r}"
    )

    # The replacement carries the locations; the old name and id no longer list.
    listed = until(lambda: _collections_named(route53, first, second),
                   lambda r: set(r) == {second})
    assert listed[second][0] == new_id, f"ListCidrCollections {listed!r}, Ref {new_id!r}"
    assert after["RangesArn"] == listed[second][1], (
        f"GetAtt Arn {after['RangesArn']!r}, listed {listed[second][1]!r}"
    )
    assert after["RangesArn"] != old_arn, f"the replacement kept the ARN {old_arn!r}"
    got = _blocks(route53, new_id)
    assert got == [_LOCATION], f"ListCidrBlocks on the replacement {got!r}"
    expect_error(lambda: route53.list_cidr_blocks(CollectionId=old_id),
                 *("NoSuchCidrCollectionException", ""))

    delete_stack(cf, stack_id)
    remaining = until(lambda: _collections_named(route53, first, second), lambda r: r == {})
    assert remaining == {}, f"after the stack delete the collections list {remaining!r}"
    expect_error(lambda: route53.list_cidr_blocks(CollectionId=new_id),
                 *("NoSuchCidrCollectionException", ""))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
