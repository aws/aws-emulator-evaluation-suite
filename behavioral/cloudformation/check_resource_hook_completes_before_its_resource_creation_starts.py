"""resource-hook-completes-before-its-resource-creation-starts."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-hook-completes-before-its-resource-creation-starts"
GROUP = "hooks"
SERVICES = ["cloudformation"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_CONTROL = "CT.SQS.PR.2"
_BODY = json.dumps({"Resources": {"Inbox": {
    "Type": "AWS::SQS::Queue", "Properties": {"SqsManagedSseEnabled": True}}}})
_OVER = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
         "DELETE_COMPLETE", "DELETE_FAILED"}


def _stop_at(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 60.0))


def _quiet_on(undo, *missing: str):
    """A cleanup running ``undo()`` that tolerates only the resource's not-found codes."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _go


def _finish(ctx, cfn, stack_id: str) -> str:
    stop = _stop_at(ctx, 600.0)
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _OVER:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack creation still {status!r} at the deadline")
        time.sleep(2)


def _tear_down(ctx, cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    stop = _stop_at(ctx, 300.0)
    while cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] != "DELETE_COMPLETE":
        if time.monotonic() > stop:
            raise AssertionError("the stack did not reach DELETE_COMPLETE in its cleanup budget")
        time.sleep(2)


def _rows(cfn, stack_id: str, logical: str) -> list:
    """The stack's events for ``logical`` in the order the stack recorded them, oldest first."""
    found = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        found += [e for e in page["StackEvents"] if e["LogicalResourceId"] == logical]
    return found[::-1]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A resource hook scoped to one stack finishes its PRE_PROVISION invocation on the queue before
    the queue's creation starts, and GetHookResult reads that invocation back as succeeded.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_StackEvent.html"""
    cfn = ctx.client("cloudformation")
    alias = f"Sim2real::Order::{ctx.unique_name('Q')[-12:]}"
    stack = ctx.unique_name("sim2real-cfn-hookorder-")

    type_arn = cfn.activate_type(Type="HOOK", PublisherId="aws-hooks",
                                 TypeName="AWS::ControlTower::Hook", TypeNameAlias=alias)["Arn"]
    ctx.on_cleanup(_quiet_on(lambda: cfn.deactivate_type(Arn=type_arn), "TypeNotFoundException"))
    home = f"arn:aws:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
    assert re.fullmatch(home + r"type/hook/.+", type_arn), f"the hook's Arn has another form: {type_arn!r}"
    cfn.set_type_configuration(TypeArn=type_arn, Configuration=json.dumps({
        "CloudFormationConfiguration": {"HookConfiguration": {
            "HookInvocationStatus": "ENABLED", "FailureMode": "WARN",
            "TargetOperations": ["RESOURCE"],
            # Hooks apply Region-wide; the filter confines this one to the stack created below.
            "StackFilters": {"FilteringCriteria": "ALL", "StackNames": {"Include": [stack]}},
            "Properties": {"ControlsToApply": _CONTROL}}}}))

    stack_id = cfn.create_stack(StackName=stack, TemplateBody=_BODY, Tags=_LABEL)["StackId"]
    ctx.on_cleanup(lambda: _tear_down(ctx, cfn, stack_id))
    assert re.fullmatch(home + rf"stack/{re.escape(stack)}/[0-9a-f-]{{36}}", stack_id), (
        "CreateStack's StackId is not this stack's ARN in this account and Region")
    status = _finish(ctx, cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the hooked stack ended {status!r}"

    rows = _rows(cfn, stack_id, "Inbox")
    hooked = [e for e in rows if e.get("HookType")]
    done = [e for e in hooked if e.get("HookStatus") == "HOOK_COMPLETE_SUCCEEDED"]
    assert len(done) == 1, f"hook rows for the queue: {[(e.get('HookStatus'), e['Timestamp']) for e in hooked]!r}"
    finished = done[0]
    assert (finished["HookType"], finished.get("HookInvocationPoint"), finished.get("HookFailureMode")) == (
        alias, "PRE_PROVISION", "WARN"), (
        f"the completed hook row reads {finished['HookType']!r} {finished.get('HookInvocationPoint')!r} "
        f"{finished.get('HookFailureMode')!r}")
    provisioning = [e for e in rows if not e.get("HookType") and e["ResourceStatus"] == "CREATE_IN_PROGRESS"
                    and e.get("PhysicalResourceId")]
    assert provisioning, f"no CREATE_IN_PROGRESS row with a physical id for the queue: {rows!r}"
    order = [e["EventId"] for e in rows]
    assert order.index(finished["EventId"]) < order.index(provisioning[0]["EventId"]), (
        "the queue's creation started before the hook completed: event order "
        f"{[(e['ResourceStatus'], e.get('HookStatus')) for e in rows]!r}")
    completed = [e for e in rows if not e.get("HookType") and e["ResourceStatus"] == "CREATE_COMPLETE"]
    assert len(completed) == 1 and order.index(provisioning[0]["EventId"]) < order.index(
        completed[0]["EventId"]), (
        f"queue rows in event order {[(e['ResourceStatus'], e.get('HookStatus')) for e in rows]!r}")

    result_id = finished.get("HookInvocationId", "")
    assert re.fullmatch(r"[0-9a-f-]{36}", result_id), f"the hook row's HookInvocationId: {result_id!r}"
    result = cfn.get_hook_result(HookResultId=result_id)
    target = result.get("Target", {})
    assert (result["Status"], result["InvocationPoint"], result.get("TypeName"),
            result.get("OriginalTypeName")) == (
        "HOOK_COMPLETE_SUCCEEDED", "PRE_PROVISION", alias, "AWS::ControlTower::Hook"), (
        f"GetHookResult read {result['Status']!r} {result['InvocationPoint']!r} "
        f"{result.get('TypeName')!r} {result.get('OriginalTypeName')!r}")
    assert (target.get("TargetType"), target.get("TargetTypeName"), target.get("Action")) == (
        "RESOURCE", "AWS::SQS::Queue", "CREATE"), f"GetHookResult target: {target!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
