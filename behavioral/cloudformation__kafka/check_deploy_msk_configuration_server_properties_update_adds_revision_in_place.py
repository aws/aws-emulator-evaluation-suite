"""deploy-msk-configuration-server-properties-update-adds-revision-in-place."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-msk-configuration-server-properties-update-adds-revision-in-place"
GROUP = "deploy"
SERVICES = ["cloudformation", "kafka"]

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

_GONE = ("BadRequestException", "Configuration ARN does not exist.")
_BEFORE = "num.partitions=3\nlog.retention.hours=72\n"
_AFTER = "num.partitions=3\nlog.retention.hours=96\n"


def _template(name, properties, description):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"BrokerConfig": {"Type": "AWS::MSK::Configuration", "Properties": {
            "Name": name, "Description": description, "ServerProperties": properties,
        }}},
        "Outputs": {
            "ConfigRef": {"Value": {"Ref": "BrokerConfig"}},
            "ConfigArn": {"Value": {"Fn::GetAtt": ["BrokerConfig", "Arn"]}},
        },
    })


def _listed_arns(kafka, name, want, budget_s=60.0):
    """ARNs ListConfigurations reports for ``name``, re-read until they equal ``want`` or time ends."""
    deadline = time.monotonic() + budget_s
    while True:
        arns = [c["Arn"] for c in paginate(kafka, "list_configurations", "Configurations")
                if c["Name"] == name]
        if arns == want or time.monotonic() > deadline:
            return arns
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack update that changes only an AWS::MSK::Configuration's ServerProperties keeps the same
    configuration ARN, adds revision 2 with the new text and keeps revision 1's text unchanged.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-msk-configuration.html
    """
    cf = ctx.client("cloudformation")
    kafka = ctx.client("kafka")
    stack = ctx.unique_name("sim2real-cfnmsk-rev-")
    name = ctx.unique_name("sim2real-cfnmsk-rev-cfg-")

    stack_id = create_stack(ctx, cf, stack, _template(name, _BEFORE, "first revision"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    out = stack_outputs(cf, stack_id)
    arn = out["ConfigRef"]
    partition = stack_id.split(":")[1]
    assert re.fullmatch(
        rf"arn:{partition}:kafka:{re.escape(ctx.region)}:{ctx.account}:configuration/"
        rf"{re.escape(name)}/[0-9a-f-]+", arn), f"Ref has an unexpected form: {arn!r}"
    assert out["ConfigArn"] == arn, f"GetAtt Arn {out['ConfigArn']!r} differs from Ref {arn!r}"
    listed = _listed_arns(kafka, name, [arn])
    assert listed == [arn], f"ListConfigurations found {listed!r} for Ref {arn!r}"
    created = kafka.describe_configuration(Arn=arn)
    assert created["LatestRevision"]["Revision"] == 1, f"after create: {created['LatestRevision']!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(name, _AFTER, "second revision"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    out = stack_outputs(cf, stack_id)
    assert (out["ConfigRef"], out["ConfigArn"]) == (arn, arn), f"update outputs {out!r}"

    # Kafka's own reads: the same configuration (no replacement) now carries two revisions.
    listed = _listed_arns(kafka, name, [arn])
    assert listed == [arn], f"ListConfigurations after the update found {listed!r}, expected [{arn!r}]"
    described = kafka.describe_configuration(Arn=arn)
    assert (described["CreationTime"], described["LatestRevision"]["Revision"]) == (
        created["CreationTime"], 2), f"after update: {described!r}"
    revisions = sorted(r["Revision"] for r in paginate(
        kafka, "list_configuration_revisions", "Revisions", Arn=arn))
    assert revisions == [1, 2], f"revisions after the update: {revisions!r}"
    first = kafka.describe_configuration_revision(Arn=arn, Revision=1)
    second = kafka.describe_configuration_revision(Arn=arn, Revision=2)
    texts = (first["ServerProperties"].decode(), second["ServerProperties"].decode())
    assert texts == (_BEFORE, _AFTER), f"revision texts {texts!r}"
    notes = (first.get("Description"), second.get("Description"))
    assert notes == ("first revision", "second revision"), f"revision descriptions {notes!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: kafka.describe_configuration(Arn=arn), timeout_s=120.0)
    expect_error(lambda: kafka.describe_configuration(Arn=arn), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
