"""invalid-asl-definition-rejected-at-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invalid-asl-definition-rejected-at-update"
GROUP = "state-machine"
SERVICES = ["cloudformation", "stepfunctions"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An UpdateStack whose new DefinitionString names a StartAt absent from States rolls the
    stack back to UPDATE_ROLLBACK_COMPLETE, and the state machine keeps serving its PRIOR
    definition under the same ARN; a well-formed update afterward still applies.
    """
    cfn = ctx.client("cloudformation")
    sfn = ctx.client("stepfunctions")

    stack = ctx.unique_name("sim2real-scn-sfnstack-")
    machine_name = ctx.unique_name("sim2real-scn-sm-")
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack))

    cfn.create_stack(
        StackName=stack,
        TemplateBody=_template(machine_name, _ASL_V1),
        Capabilities=["CAPABILITY_IAM"],
        OnFailure="DELETE",
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    status = _wait_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", (
        f"the setup stack ended {status!r}, expected 'CREATE_COMPLETE'; failed resources: "
        f"{_failure_reasons(cfn, stack)!r}"
    )
    sm_arn = _physical_ids(cfn, stack)["Machine"]
    live = sfn.describe_state_machine(stateMachineArn=sm_arn)
    assert live["status"] == "ACTIVE" and live["definition"] == _ASL_V1, (
        f"the deployed machine is {live['status']!r} serving {live['definition']!r}, expected "
        f"ACTIVE serving the template's definition — without this the rollback below proves nothing"
    )

    # break exactly one thing: the update's StartAt names a state absent from States
    cfn.update_stack(
        StackName=stack,
        TemplateBody=_template(machine_name, _ASL_UNREACHABLE_START),
        Capabilities=["CAPABILITY_IAM"],
    )
    rb_status = _wait_terminal(cfn, stack)
    assert rb_status == "UPDATE_ROLLBACK_COMPLETE", (
        f"the stack ended {rb_status!r} after an update whose StartAt names a missing state, "
        f"expected 'UPDATE_ROLLBACK_COMPLETE'; failed resources: {_failure_reasons(cfn, stack)!r}"
    )
    reason = _machine_update_failed_reason(cfn, stack)
    assert "MISSING_TRANSITION_TARGET" in reason, (
        f"the Machine resource's UPDATE_FAILED reason does not carry Step Functions' definition "
        f"error: {reason!r}"
    )
    assert "Bootstrap at /StartAt" in reason, (
        f"the Machine resource's UPDATE_FAILED reason does not locate the missing target "
        f"'Bootstrap' at /StartAt: {reason!r}"
    )

    # the effect is absent: the prior definition, status and ARN all survive the rollback
    after_bad = sfn.describe_state_machine(stateMachineArn=sm_arn)
    assert after_bad["definition"] == _ASL_V1, (
        f"after the rolled-back update the machine serves {after_bad['definition']!r}, expected "
        f"the ORIGINAL definition — a failed update must not have touched it"
    )
    assert after_bad["status"] == "ACTIVE", (
        f"after the rolled-back update the machine reports {after_bad['status']!r}, expected "
        f"'ACTIVE'"
    )
    assert _physical_ids(cfn, stack)["Machine"] == sm_arn, (
        "the Machine resource's physical id changed across the rolled-back update — it must stay "
        "the identical resource, never replaced"
    )

    # restore: a well-formed update, not merely the original definition, still applies
    cfn.update_stack(
        StackName=stack,
        TemplateBody=_template(machine_name, _ASL_V2),
        Capabilities=["CAPABILITY_IAM"],
    )
    ok_status = _wait_terminal(cfn, stack)
    assert ok_status == "UPDATE_COMPLETE", (
        f"a well-formed update issued right after the rollback ended {ok_status!r}, expected "
        f"'UPDATE_COMPLETE' — without this the rollback above could be a stack stuck forever, not "
        f"a correct refusal; failed resources: {_failure_reasons(cfn, stack)!r}"
    )
    after_good = sfn.describe_state_machine(stateMachineArn=sm_arn)
    assert after_good["definition"] == _ASL_V2, (
        f"the machine serves {after_good['definition']!r} after the well-formed update, expected "
        f"the new definition — the stack must still be able to apply a real change"
    )


# ===== helpers =====
_STATES_V1 = {
    "Normalize": {
        "Type": "Pass",
        "Parameters": {"taskId.$": "$.taskId", "status": "NORMALIZED"},
        "ResultPath": "$.detail",
        "Next": "TaskSucceeded",
    },
    "TaskSucceeded": {"Type": "Succeed"},
}
_ASL_V1 = json.dumps({"Comment": "orchestration", "StartAt": "Normalize", "States": _STATES_V1})
#: The ONE broken thing: StartAt names a state the map does not contain.
_ASL_UNREACHABLE_START = json.dumps(
    {"Comment": "orchestration", "StartAt": "Bootstrap", "States": _STATES_V1}
)
#: A second, genuinely different well-formed definition — not the original — so UPDATE_COMPLETE
#: below proves the stack can still apply a real change, not that it merely reverted.
_STATES_V2 = {
    "Normalize": {
        "Type": "Pass",
        "Parameters": {"taskId.$": "$.taskId", "status": "NORMALIZED"},
        "ResultPath": "$.detail",
        "Next": "Audit",
    },
    "Audit": {"Type": "Pass", "ResultPath": "$.audited", "Next": "TaskSucceeded"},
    "TaskSucceeded": {"Type": "Succeed"},
}
_ASL_V2 = json.dumps({"Comment": "orchestration-v2", "StartAt": "Normalize", "States": _STATES_V2})

_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)

_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "GONE",
}
_STACK_DEADLINE_S = 600.0


def _template(machine_name: str, definition: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": json.loads(_TRUST),
                    "Tags": [{"Key": "sim2real:managed", "Value": "true"}],
                },
            },
            "Machine": {
                "Type": "AWS::StepFunctions::StateMachine",
                "Properties": {
                    "StateMachineName": machine_name,
                    "RoleArn": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "DefinitionString": definition,
                    "Tags": [{"Key": "sim2real:managed", "Value": "true"}],
                },
            },
        },
    })


def _stack_status(cfn, stack: str) -> str:
    try:
        return cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise


def _wait_terminal(cfn, stack: str, *, timeout_s: float = _STACK_DEADLINE_S) -> str:
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        status = _stack_status(cfn, stack)
        if status in _TERMINAL:
            return status
        time.sleep(5.0)
    raise AssertionError(
        f"stack {stack} did not reach a terminal state within {timeout_s}s; last status {status!r}"
    )


def _stack_events(cfn, stack: str) -> list[dict]:
    """All events, newest first."""
    out: list[dict] = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack):
        out.extend(page["StackEvents"])
    return out


def _failure_reasons(cfn, stack: str) -> list[tuple[str, str, str]]:
    return [
        (e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason") or "")
        for e in _stack_events(cfn, stack) if e["ResourceStatus"].endswith("_FAILED")
    ]


def _machine_update_failed_reason(cfn, stack: str) -> str:
    events = _stack_events(cfn, stack)
    hits = [e for e in events
            if e["LogicalResourceId"] == "Machine" and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert len(hits) == 1, (
        f"expected exactly one UPDATE_FAILED event for the Machine resource, got "
        f"{[(e['ResourceStatus'], e.get('ResourceStatusReason')) for e in events if e['LogicalResourceId'] == 'Machine']!r}"
    )
    return hits[0].get("ResourceStatusReason") or ""


def _physical_ids(cfn, stack: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        for r in page["StackResourceSummaries"]:
            out[r["LogicalResourceId"]] = r.get("PhysicalResourceId", "")
    return out


def _delete_stack(cfn, stack: str) -> None:
    """A failed delete raises, so a leak is reported rather than hidden as a clean teardown."""
    try:
        cfn.delete_stack(StackName=stack)
    except ClientError as exc:
        if "does not exist" in str(exc):
            return
        raise
    status = _wait_terminal(cfn, stack)
    if status not in ("DELETE_COMPLETE", "GONE"):
        raise RuntimeError(f"stack {stack} teardown ended {status!r}, not 'DELETE_COMPLETE'")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
