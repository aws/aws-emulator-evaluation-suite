"""deploy-connect-predefined-attribute-duplicate-name-rejected-leaving-the-original."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-connect-predefined-attribute-duplicate-name-rejected-leaving-the-original"
GROUP = "deploy"
SERVICES = ["cloudformation", "connect"]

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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def _template(alias, name, values, twin=None):
    def attribute(attr_name, attr_values):
        return {
            "Type": "AWS::Connect::PredefinedAttribute",
            "Properties": {
                "InstanceArn": {"Fn::GetAtt": ["Instance", "Arn"]},
                "Name": attr_name,
                "Values": {"StringList": attr_values},
            },
        }

    resources = {
        "Instance": {
            "Type": "AWS::Connect::Instance",
            "Properties": {
                "IdentityManagementType": "CONNECT_MANAGED",
                "InstanceAlias": alias,
                "Attributes": {"InboundCalls": False, "OutboundCalls": False},
            },
        },
        "Region": attribute(name, values),
    }
    if twin is not None:
        resources["Twin"] = attribute(*twin)
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {"InstanceArn": {"Value": {"Fn::GetAtt": ["Instance", "Arn"]}}},
    })


def _listed_names(connect, instance_id):
    """The instance's own predefined attribute names, without the system ``connect:`` set."""
    return sorted(a["Name"] for a in paginate(
        connect, "list_predefined_attributes", "PredefinedAttributeSummaryList",
        InstanceId=instance_id) if not a["Name"].startswith("connect:"))


def _attribute(connect, instance_id, name):
    got = connect.describe_predefined_attribute(InstanceId=instance_id, Name=name)
    got = got["PredefinedAttribute"]
    return got["Name"], sorted(got["Values"]["StringList"])


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second Connect predefined attribute reusing an existing name fails and rolls back.

    The original keeps its values and stays the only one listed, and the same twin under a
    fresh name deploys.
    """
    cf = ctx.client("cloudformation")
    connect = ctx.client("connect")
    stack = ctx.unique_name("sim2real-cfnpadup-")
    alias = ctx.unique_name("sim2real-padup-")
    name = ctx.unique_name("sim2real-region-")
    fresh = ctx.unique_name("sim2real-zone-")
    values = ["east", "west"]

    stack_id = create_stack(ctx, cf, stack, _template(alias, name, values))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    instance_arn = stack_outputs(cf, stack_id)["InstanceArn"]
    instance_id = instance_arn.rsplit("/", 1)[1]
    assert _attribute(connect, instance_id, name) == (name, values), "control attribute differs"

    # The break: a second resource declaring the name already in use, with different values.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(alias, name, values, (name, ["north"])))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"duplicate-name update ended {status!r}"
    # CloudFormation itself refuses a second resource with the primary identifier of a live one.
    reason = failed_reason(stack_events(cf, stack_id), "Twin")
    want = f"{instance_arn}|{name} already exists in stack {stack_id}"
    assert reason == want, (
        f"Twin reason {masked(reason, ctx.account, stack, name, instance_id)!r}, expected "
        f"{masked(want, ctx.account, stack, name, instance_id)!r}"
    )

    # The rollback left the original untouched: same values, still the only attribute listed.
    assert _attribute(connect, instance_id, name) == (name, values), (
        f"after the rollback the original reads {_attribute(connect, instance_id, name)!r}"
    )
    listed = _listed_names(connect, instance_id)
    assert listed == [name], f"ListPredefinedAttributes after the rollback: {listed!r}"

    # Restore: the identical twin under a fresh name deploys beside the original.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(alias, name, values, (fresh, ["north"])))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"fresh-name update ended {status!r}"
    assert _attribute(connect, instance_id, fresh) == (fresh, ["north"]), "twin did not deploy"
    assert _attribute(connect, instance_id, name) == (name, values), "original changed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
