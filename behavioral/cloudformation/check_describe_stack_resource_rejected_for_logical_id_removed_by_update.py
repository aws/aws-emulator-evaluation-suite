"""describe-stack-resource-rejected-for-logical-id-removed-by-update."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-stack-resource-rejected-for-logical-id-removed-by-update"
GROUP = "stack-resources"
SERVICES = ["cloudformation"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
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


def _handles_template(*logical_ids):
    """Wait-condition handles: resources CloudFormation creates without another service."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {lid: {"Type": "AWS::CloudFormation::WaitConditionHandle"}
                      for lid in logical_ids},
    })


def _logical_ids(cf, stack_id):
    """The logical ids DescribeStackResources reports for the stack, sorted."""
    rows = cf.describe_stack_resources(StackName=stack_id)["StackResources"]
    return sorted(r["LogicalResourceId"] for r in rows)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeStackResource refuses a logical id an update removed, while the stack still answers.

    The kept resource is untouched, and re-adding the removed id makes the identical call succeed.
    """
    cf = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-cfnres-drop-")

    stack_id = create_stack(ctx, cf, stack, _handles_template("Kept", "Removable"))
    arn_prefix = f"arn:aws:cloudformation:{ctx.region}:{ctx.account}:stack/{stack}/"
    assert stack_id.startswith(arn_prefix) and _UUID.fullmatch(stack_id[len(arn_prefix):]), (
        f"CreateStack StackId is not this stack's ARN ending in a UUID (length {len(stack_id)})"
    )
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )

    # Positive control: before the update both logical ids resolve.
    kept = cf.describe_stack_resource(StackName=stack, LogicalResourceId="Kept")
    kept_physical = kept["StackResourceDetail"]["PhysicalResourceId"]
    url = urlsplit(kept_physical)
    shape = (url.scheme, bool(url.netloc), bool(url.path.strip("/")), bool(url.query))
    assert shape == ("https", True, True, True), (
        f"Kept's PhysicalResourceId is not a presigned https URL (scheme, host, path, query): "
        f"{shape!r}"
    )
    before = cf.describe_stack_resource(StackName=stack, LogicalResourceId="Removable")
    assert before["StackResourceDetail"]["ResourceStatus"] == "CREATE_COMPLETE", (
        f"Removable reads {before['StackResourceDetail']['ResourceStatus']!r} before the update"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_handles_template("Kept"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"update dropping Removable ended {status!r}"

    try:
        got = cf.describe_stack_resource(StackName=stack, LogicalResourceId="Removable")
    except ClientError as exc:
        err = exc.response["Error"]
        refusal = (err.get("Code"), err.get("Message", "").replace(stack, "<stack>"))
    else:
        raise AssertionError(f"a removed logical id still resolves: {got['StackResourceDetail']!r}")
    assert refusal == ("ValidationError", "Resource Removable does not exist for stack <stack>"), (
        f"refusal for the removed logical id was {refusal!r}"
    )

    # Absence through an independent read, and the kept resource is the same one.
    assert _logical_ids(cf, stack_id) == ["Kept"], f"stack lists {_logical_ids(cf, stack_id)!r}"
    kept_after = cf.describe_stack_resource(StackName=stack, LogicalResourceId="Kept")
    assert kept_after["StackResourceDetail"]["PhysicalResourceId"] == kept_physical, (
        "the kept handle's physical id changed across an update that did not touch it"
    )

    # Restore the one removed thing: the identical call now succeeds.
    cf.update_stack(StackName=stack_id, TemplateBody=_handles_template("Kept", "Removable"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"update restoring Removable ended {status!r}"
    again = cf.describe_stack_resource(StackName=stack, LogicalResourceId="Removable")
    detail = again["StackResourceDetail"]
    assert (detail["LogicalResourceId"], detail["ResourceStatus"], detail["StackId"]) == (
        "Removable", "CREATE_COMPLETE", stack_id
    ), f"restored Removable reads {detail['LogicalResourceId']!r} {detail['ResourceStatus']!r}"
    assert _logical_ids(cf, stack_id) == ["Kept", "Removable"], (
        f"stack lists {_logical_ids(cf, stack_id)!r} after the restore"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
