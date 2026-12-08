"""deploy-rex-local-index-reads-back-retags-in-place-then-deleted-with-stack."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rex-local-index-reads-back-retags-in-place-then-deleted-with-stack"
GROUP = "deploy"
SERVICES = ["cloudformation", "resource-explorer-2"]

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


# ---- Check-specific: the template, then run(). ----

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _index_template(label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"RegionIndex": {
            "Type": "AWS::ResourceExplorer2::Index",
            "Properties": {"Type": "LOCAL", "Tags": {"sim2real-label": label}},
        }},
        "Outputs": {
            "IndexRef": {"Value": {"Ref": "RegionIndex"}},
            "IndexArn": {"Value": {"Fn::GetAtt": ["RegionIndex", "Arn"]}},
        },
    })


def _user_tags(tag_map):
    """The index tags without the aws: system tags CloudFormation may add."""
    return {k: v for k, v in (tag_map or {}).items() if not k.startswith("aws:")}


def _index_state(rex):
    """GetIndex's State, or None when the Region has never held an index."""
    try:
        return rex.get_index()["State"]
    except ClientError as exc:
        if exc.response["Error"].get("Message") == "No index found for the account.":
            return None
        raise


# The Region holds at most one index; a failure on the prior-index assertion is the
# environment, not the target.
@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "resource:account-singleton:resource-explorer-index")
def run(ctx) -> None:
    """A stack's LOCAL Resource Explorer index reads back through GetIndex and ListIndexes.

    A tag update keeps the same index ARN, and deleting the stack leaves the Region with no index.
    """
    cf = ctx.client("cloudformation")
    rex = ctx.client("resource-explorer-2")
    stack = ctx.unique_name("sim2real-cfnrex-idx-")

    # The index is a per-Region singleton: the Region starts with none, or only a deleted one.
    prior = _index_state(rex)
    assert prior in (None, "DELETED"), f"the Region already holds a live index: {prior!r}"

    stack_id = create_stack(ctx, cf, stack, _index_template("first"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    prefix = f"arn:{partition}:resource-explorer-2:{ctx.region}:{ctx.account}:index/"
    ref = out["IndexRef"]
    assert ref.startswith(prefix) and _UUID.match(ref[len(prefix):]), f"Ref {ref!r}"
    assert out["IndexArn"] == ref, f"GetAtt Arn {out['IndexArn']!r} != Ref {ref!r}"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="RegionIndex"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == ref, f"PhysicalResourceId {physical!r} != Ref {ref!r}"

    listed = until(
        lambda: [i for i in paginate(rex, "list_indexes", "Indexes", Regions=[ctx.region])
                 if i["Arn"] == ref],
        bool,
    )
    assert listed == [{"Region": ctx.region, "Arn": ref, "Type": "LOCAL"}], (
        f"ListIndexes rows for the Ref: {listed!r}"
    )
    index = until(lambda: rex.get_index(), lambda i: i["State"] == "ACTIVE", timeout_s=300.0)
    got = {k: index.get(k) for k in ("Arn", "Type", "State")}
    assert got == {"Arn": ref, "Type": "LOCAL", "State": "ACTIVE"}, f"GetIndex {got!r}"
    assert _user_tags(index.get("Tags")) == {"sim2real": stack, "sim2real-label": "first"}, (
        f"GetIndex tags {index.get('Tags')!r}"
    )

    # Tags update without interruption: the same index carries the new value.
    cf.update_stack(StackName=stack_id, TemplateBody=_index_template("second"),
                    Tags=[{"Key": "sim2real", "Value": stack}])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"retag update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = until(lambda: rex.get_index(),
                  lambda i: _user_tags(i.get("Tags")).get("sim2real-label") == "second")
    assert (after["Arn"], after["CreatedAt"]) == (ref, index["CreatedAt"]), (
        f"after the tag update GetIndex reads Arn {after['Arn']!r}, created {after['CreatedAt']!r}"
    )
    assert _user_tags(after.get("Tags")) == {"sim2real": stack, "sim2real-label": "second"}, (
        f"GetIndex tags after update {after.get('Tags')!r}"
    )

    delete_stack(cf, stack_id)
    # A deleted index stays readable by GetIndex as a DELETED record of the same ARN.
    gone = until(lambda: rex.get_index(), lambda i: i["State"] == "DELETED", timeout_s=300.0)
    got = {k: gone.get(k) for k in ("Arn", "Type", "State")}
    assert got == {"Arn": ref, "Type": "LOCAL", "State": "DELETED"}, f"GetIndex {got!r}"
    remaining = until(
        lambda: [i for i in paginate(rex, "list_indexes", "Indexes", Regions=[ctx.region])
                 if i["Arn"] == ref],
        lambda rows: not rows,
    )
    assert remaining == [], f"ListIndexes still lists the deleted index: {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
