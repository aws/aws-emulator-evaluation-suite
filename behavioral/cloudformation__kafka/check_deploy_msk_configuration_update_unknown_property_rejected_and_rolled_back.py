"""deploy-msk-configuration-update-unknown-property-rejected-and-rolled-back."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-msk-configuration-update-unknown-property-rejected-and-rolled-back"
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

_BASE = "log.retention.hours=12\n"
_UNKNOWN = "log.retention.hours=12\nsim2real.not.a.broker.property=1\n"
_LEGAL = "log.retention.hours=12\nnum.partitions=4\n"


def _template(name, properties):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"BrokerConfig": {"Type": "AWS::MSK::Configuration", "Properties": {
            "Name": name, "ServerProperties": properties,
        }}},
        "Outputs": {"ConfigRef": {"Value": {"Ref": "BrokerConfig"}}},
    })


def _texts(kafka, arn):
    """``{revision: ServerProperties text}`` for every revision of configuration ``arn``."""
    numbers = [r["Revision"] for r in paginate(
        kafka, "list_configuration_revisions", "Revisions", Arn=arn)]
    return {n: kafka.describe_configuration_revision(Arn=arn, Revision=n)["ServerProperties"].decode()
            for n in sorted(numbers)}


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack update giving an AWS::MSK::Configuration an unknown server property fails in the
    resource handler and rolls back without a new revision; the legal neighbour then updates.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/msk-configuration-properties.html
    """
    cf = ctx.client("cloudformation")
    kafka = ctx.client("kafka")
    stack = ctx.unique_name("sim2real-cfnmsk-bad-")
    name = ctx.unique_name("sim2real-cfnmsk-bad-cfg-")

    stack_id = create_stack(ctx, cf, stack, _template(name, _BASE))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    arn = stack_outputs(cf, stack_id)["ConfigRef"]
    assert re.fullmatch(
        rf"arn:[^:]+:kafka:{re.escape(ctx.region)}:{ctx.account}:configuration/"
        rf"{re.escape(name)}/[0-9a-f-]+", arn), f"Ref has an unexpected form: {arn!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(name, _UNKNOWN))
    status = wait_stack(cf, stack_id)
    events = stack_events(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"bad update ended {status!r}: {decisive_rows(events)!r}"
    failed = decisive_rows(events, "BrokerConfig").count(("BrokerConfig", "UPDATE_FAILED"))
    assert failed == 1, f"expected one BrokerConfig UPDATE_FAILED row, got {decisive_rows(events)!r}"
    rows = [r for r in decisive_rows(events) if r[0] in ("BrokerConfig", stack)]
    assert rows[-3:] == [("BrokerConfig", "UPDATE_FAILED"), ("BrokerConfig", "UPDATE_COMPLETE"),
                         (stack, "UPDATE_ROLLBACK_COMPLETE")], f"update and rollback rows {rows!r}"

    # Kafka's own reads after the rollback: still one revision holding the original text.
    texts = _texts(kafka, arn)
    assert texts == {1: _BASE}, f"revisions after the rolled-back update: {texts!r}"
    latest = kafka.describe_configuration(Arn=arn)["LatestRevision"]["Revision"]
    assert latest == 1, f"LatestRevision after the rollback {latest!r}, expected 1"

    # The legal neighbour (a known property in the same place) updates the same stack.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(name, _LEGAL))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"legal update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    texts = _texts(kafka, arn)
    assert texts == {1: _BASE, 2: _LEGAL}, f"revisions after the legal update: {texts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
