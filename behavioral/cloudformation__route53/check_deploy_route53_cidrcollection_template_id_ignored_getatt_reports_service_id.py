"""deploy-route53-cidrcollection-template-id-ignored-getatt-reports-service-id."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53-cidrcollection-template-id-ignored-getatt-reports-service-id"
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

def _template(collection_name, declared_id):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Pool": {"Type": "AWS::Route53::CidrCollection", "Properties": {
            "Name": collection_name,
            "Id": declared_id,
            "Locations": [{"LocationName": "branch", "CidrList": ["203.0.113.0/24"]}],
        }}},
        "Outputs": {
            "PoolRef": {"Value": {"Ref": "Pool"}},
            "PoolId": {"Value": {"Fn::GetAtt": ["Pool", "Id"]}},
            "PoolArn": {"Value": {"Fn::GetAtt": ["Pool", "Arn"]}},
        },
    })


def _listed(route53, name):
    return [(c["Id"], c["Arn"])
            for c in paginate(route53, "list_cidr_collections", "CidrCollections")
            if c["Name"] == name]


def _delete_collection(route53, collection_id):
    """Empty the collection's locations, then delete it; an already deleted one is gone."""
    try:
        blocks = paginate(route53, "list_cidr_blocks", "CidrBlocks", CollectionId=collection_id)
        by_location = {}
        for b in blocks:
            by_location.setdefault(b["LocationName"], []).append(b["CidrBlock"])
        if by_location:
            route53.change_cidr_collection(Id=collection_id, Changes=[
                {"LocationName": loc, "Action": "DELETE_IF_EXISTS", "CidrList": cidrs}
                for loc, cidrs in by_location.items()])
        route53.delete_cidr_collection(Id=collection_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchCidrCollectionException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CIDR collection's Id is read-only: a template value for it is ignored, not honoured.

    Ref and GetAtt Id report the id Route 53 assigned, and the declared id names no collection.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-route53-cidrcollection.html
    """
    cf = ctx.client("cloudformation")
    route53 = ctx.client("route53")
    stack = ctx.unique_name("sim2real-xsvc-r53cidr-id-")
    name = ctx.unique_name("sim2real-xsvc-cidr-id-")
    declared = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{name}.example.com"))

    stack_id = create_stack(ctx, cf, stack, _template(name, declared))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    listed = until(lambda: _listed(route53, name), bool)
    assert len(listed) == 1, f"ListCidrCollections holds {len(listed)} collections named the stack's"
    service_id, service_arn = listed[0]
    ctx.on_cleanup(lambda: _delete_collection(route53, service_id))
    assert service_id != declared, "Route 53 adopted the id the template declared"
    got = (out["PoolRef"], out["PoolId"], out["PoolArn"])
    assert got == (service_id, service_id, service_arn), (
        f"Ref, GetAtt Id and Arn {got!r}; Route 53 lists {listed[0]!r}"
    )
    partition = stack_id.split(":")[1]
    assert service_arn == f"arn:{partition}:route53:::cidrcollection/{service_id}", (
        f"listed Arn {service_arn!r} for id {service_id!r}"
    )
    blocks = paginate(route53, "list_cidr_blocks", "CidrBlocks", CollectionId=service_id)
    got = [(b["LocationName"], b["CidrBlock"]) for b in blocks]
    assert got == [("branch", "203.0.113.0/24")], f"ListCidrBlocks {got!r}"
    expect_error(lambda: route53.list_cidr_blocks(CollectionId=declared),
                 *("NoSuchCidrCollectionException", ""))

    # The stack delete resolves the collection by its primary identifier, the Id in the resource
    # model; the collection Route 53 created is deleted directly whether or not the stack removed it.
    delete_stack(cf, stack_id)
    _delete_collection(route53, service_id)
    left = until(lambda: _listed(route53, name), lambda r: r == [])
    assert left == [], f"after the stack delete ListCidrCollections holds {left!r}"
    expect_error(lambda: route53.list_cidr_blocks(CollectionId=service_id),
                 *("NoSuchCidrCollectionException", ""))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
