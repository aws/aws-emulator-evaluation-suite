"""control-hook-warn-finding-is-a-hook-row-not-a-validation-event."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "control-hook-warn-finding-is-a-hook-row-not-a-validation-event"
GROUP = "hooks"
SERVICES = ["cloudformation"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _quiet_if(undo, *gone):
    """A cleanup running ``undo`` that returns quietly only on the resource's not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _until(read, ok, what, limit_s=600.0):
    """Repeat ``read()`` until ``ok(value)``; raise with the last value at the limit."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: still {value!r} after {limit_s}s")
        time.sleep(2)


def _template() -> str:
    """Two queues: one with no KMS key, one with the AWS managed SQS key."""
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "PlainQueue": {"Type": "AWS::SQS::Queue", "Properties": {}},
        "KeyedQueue": {"Type": "AWS::SQS::Queue", "Properties": {"KmsMasterKeyId": "alias/aws/sqs"}},
    }})


def _events(cfn, **where) -> list[dict]:
    """Every DescribeEvents operation event for a stack or a change set."""
    out: list[dict] = []
    kw = dict(where)
    while True:
        page = cfn.describe_events(**kw)
        out.extend(page["OperationEvents"])
        if not page.get("NextToken"):
            return out
        kw["NextToken"] = page["NextToken"]


def _delete_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    cfn.delete_stack(StackName=stack_id)
    final = _until(lambda: cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"],
                   lambda s: s in ("DELETE_COMPLETE", "DELETE_FAILED"), f"stack {stack_id} deletion")
    if final != "DELETE_COMPLETE":
        raise RuntimeError(f"stack deletion ended {final}")


def _operation_types(events: list[dict]) -> set:
    """The OperationType values the events carry."""
    return {e.get("OperationType") for e in events}


def _validation_rows(events: list[dict]) -> list[dict]:
    """The operation events that carry a validation finding."""
    return [e for e in events if e["EventType"] == "VALIDATION_ERROR" or "ValidationName" in e]


def _hook_rows(cfn, stack_id: str) -> dict:
    """``{logical id: (HookStatus, HookFailureMode, HookStatusReason)}`` of each final hook row."""
    final: dict = {}
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        for e in page["StackEvents"]:
            if e.get("HookType") and e["HookStatus"] != "HOOK_IN_PROGRESS":
                final.setdefault(e["LogicalResourceId"], (e["HookStatus"], e.get("HookFailureMode"),
                                                          e.get("HookStatusReason", "")))
    return final


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Control Tower hook in WARN mode scoped to one stack fails only the queue without encryption at
    rest and lets the stack create; its finding is a hook row of the stack events, not a DescribeEvents
    validation event.

    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/hooks-userguide/proactive-controls-hooks-activate-hooks.html
    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/hooks-userguide/aws-managed-proactive-controls-findings.html"""
    cfn = ctx.client("cloudformation")
    alias = f"Sim2real::Ctrl::{ctx.unique_name('C')[-20:].replace('-', '')}"
    stack = ctx.unique_name("sim2real-cfn-ctrl-")

    type_arn = cfn.activate_type(Type="HOOK", PublisherId="aws-hooks",
                                 TypeName="AWS::ControlTower::Hook", TypeNameAlias=alias)["Arn"]
    ctx.on_cleanup(_quiet_if(lambda: cfn.deactivate_type(Arn=type_arn), "TypeNotFoundException"))
    home = f"arn:aws:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
    assert re.fullmatch(home + r"type/hook/.+", type_arn), (
        f"the activated hook's Arn is not a hook type ARN of this account and Region: {type_arn!r}")
    cfn.set_type_configuration(TypeArn=type_arn, Configuration=json.dumps({
        "CloudFormationConfiguration": {"HookConfiguration": {
            "HookInvocationStatus": "ENABLED", "FailureMode": "WARN",
            "TargetOperations": ["RESOURCE"],
            # A hook acts on every stack of the Region; only this check's stack is named.
            "StackFilters": {"FilteringCriteria": "ALL", "StackNames": {"Include": [stack]}},
            "Properties": {"ControlsToApply": "CT.SQS.PR.2"}}}}))

    made = cfn.create_change_set(StackName=stack, ChangeSetName="review", ChangeSetType="CREATE",
                                 TemplateBody=_template(), Tags=_LABEL)
    stack_id, cs_id = made["StackId"], made["Id"]
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_id))
    assert re.fullmatch(home + rf"stack/{re.escape(stack)}/[0-9a-f-]{{36}}", stack_id), (
        f"the StackId is not this stack's ARN: {stack_id!r}")
    assert re.fullmatch(home + r"changeSet/review/[0-9a-f-]{36}", cs_id), (
        f"the change set Id is not this change set's ARN: {cs_id!r}")
    cs = _until(lambda: cfn.describe_change_set(ChangeSetName=cs_id),
                lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"), "change set")
    assert cs["Status"] == "CREATE_COMPLETE", f"the change set ended {cs['Status']!r}"
    events = _events(cfn, ChangeSetName=cs_id)
    assert "CREATE_CHANGESET" in _operation_types(events), (
        f"DescribeEvents for the change set read no CREATE_CHANGESET event: {_operation_types(events)!r}")
    found = _validation_rows(events)
    assert found == [], f"the change set carried validation events: {found!r}"

    cfn.execute_change_set(ChangeSetName=cs_id)
    status = _until(lambda: cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"],
                    lambda s: not s.endswith("_IN_PROGRESS"), "stack create")
    assert status == "CREATE_COMPLETE", f"a WARN finding still stopped the stack: {status!r}"
    created = sorted((r["LogicalResourceId"], r["ResourceStatus"])
                     for r in cfn.describe_stack_resources(StackName=stack_id)["StackResources"])
    assert created == [("KeyedQueue", "CREATE_COMPLETE"), ("PlainQueue", "CREATE_COMPLETE")], (
        f"stack resources under the WARN hook: {created!r}")

    rows = _hook_rows(cfn, stack_id)
    shape = {k: v[:2] for k, v in rows.items()}
    assert shape == {"PlainQueue": ("HOOK_COMPLETE_FAILED", "WARN"),
                     "KeyedQueue": ("HOOK_COMPLETE_SUCCEEDED", "WARN")}, f"hook rows per queue: {rows!r}"
    assert "[CT.SQS.PR.2]" in rows["PlainQueue"][2], (
        f"the failed hook row does not name the control: {rows['PlainQueue'][2]!r}")
    events = _events(cfn, StackName=stack_id)
    assert "CREATE_STACK" in _operation_types(events), (
        f"DescribeEvents for the stack read no CREATE_STACK event: {_operation_types(events)!r}")
    found = _validation_rows(events)
    assert found == [], f"the stack operation carried validation events: {found!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
