"""deploy-connect-predefined-attribute-round-trip-update-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-predefined-attribute-round-trip-update-then-child-and-stack-delete"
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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

_GONE = ("ResourceNotFoundException", "Resource not found")


def _template(alias, attr_name, values, with_attribute=True):
    resources = {
        "Instance": {
            "Type": "AWS::Connect::Instance",
            "Properties": {
                "IdentityManagementType": "CONNECT_MANAGED",
                "InstanceAlias": alias,
                "Attributes": {"InboundCalls": False, "OutboundCalls": False},
            },
        },
    }
    outputs = {
        "InstanceArn": {"Value": {"Fn::GetAtt": ["Instance", "Arn"]}},
    }
    if with_attribute:
        resources["Tier"] = {
            "Type": "AWS::Connect::PredefinedAttribute",
            "Properties": {
                "InstanceArn": {"Fn::GetAtt": ["Instance", "Arn"]},
                "Name": attr_name,
                "Values": {"StringList": values},
            },
        }
        outputs["TierRef"] = {"Value": {"Ref": "Tier"}}
        outputs["TierRegion"] = {"Value": {"Fn::GetAtt": ["Tier", "LastModifiedRegion"]}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _failures(cf, stack_id):
    """Each failed resource row of the stack with its reason."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e["ResourceStatus"].endswith("FAILED")]


def _listed_names(connect, instance_id):
    """The instance's own predefined attribute names, without the system ``connect:`` set."""
    return sorted(a["Name"] for a in paginate(
        connect, "list_predefined_attributes", "PredefinedAttributeSummaryList",
        InstanceId=instance_id) if not a["Name"].startswith("connect:"))


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Connect predefined attribute reads back through Connect and updates in place.

    Its name and values match and a value added in place shows; an update that drops it leaves
    the instance without it, and deleting the stack removes the instance.
    """
    cf = ctx.client("cloudformation")
    connect = ctx.client("connect")
    stack = ctx.unique_name("sim2real-cfnpa-")
    alias = ctx.unique_name("sim2real-pa-")
    attr = ctx.unique_name("sim2real-tier-")
    first = ["gold", "silver", "bronze"]
    second = ["gold", "silver", "bronze", "platinum"]

    stack_id = create_stack(ctx, cf, stack, _template(alias, attr, first))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}: {_failures(cf, stack_id)!r}"
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]

    # The instance the attribute lives on, found by its alias in an independent list.
    instances = [i for i in paginate(connect, "list_instances", "InstanceSummaryList")
                 if i.get("InstanceAlias") == alias]
    assert [i["Arn"] for i in instances] == [out["InstanceArn"]], (
        f"ListInstances with the alias: {len(instances)} entries; outputs {sorted(out)!r}"
    )
    instance_id = instances[0]["Id"]
    instance_arn = f"arn:{partition}:connect:{ctx.region}:{ctx.account}:instance/{instance_id}"
    assert out["InstanceArn"] == instance_arn, "instance GetAtt Arn is not the documented form"

    # Ref names the attribute; the name is in Connect's own list of the instance's attributes.
    listed = until(lambda: _listed_names(connect, instance_id), lambda names: names == [attr])
    assert listed == [attr], f"ListPredefinedAttributes holds {listed!r}, expected [{attr!r}]"
    assert out["TierRef"] == f"{instance_arn}|{attr}", "Ref is not instance ARN|attribute name"

    read = connect.describe_predefined_attribute(InstanceId=instance_id, Name=attr)
    read = read["PredefinedAttribute"]
    shape = (read["Name"], sorted(read["Values"]["StringList"]))
    assert shape == (attr, sorted(first)), f"DescribePredefinedAttribute read {shape!r}"
    regions = {"GetAtt": out["TierRegion"], "read": read["LastModifiedRegion"]}
    assert regions == {"GetAtt": ctx.region, "read": ctx.region}, f"LastModifiedRegion {regions!r}"

    # A value added in place: the same attribute, now with four values.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(alias, attr, second))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"value-adding update ended {status!r}"
    after = connect.describe_predefined_attribute(InstanceId=instance_id, Name=attr)
    values = sorted(after["PredefinedAttribute"]["Values"]["StringList"])
    assert values == sorted(second), f"after the update the attribute holds {values!r}"
    assert stack_outputs(cf, stack_id)["TierRef"] == out["TierRef"], "update replaced it"

    # Child before parent: dropping the attribute removes it while the instance still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(alias, attr, second, False))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"attribute-removing update ended {status!r}"
    live = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
    assert live == "ACTIVE", f"instance reads {live!r} after the child update"
    until(lambda: _listed_names(connect, instance_id), lambda names: names == [])
    expect_error(
        lambda: connect.describe_predefined_attribute(InstanceId=instance_id, Name=attr),
        *_GONE,
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id))
    instance_gone = ("ResourceNotFoundException", f"Instance {instance_id} not found")
    expect_error(lambda: connect.describe_instance(InstanceId=instance_id), *instance_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
