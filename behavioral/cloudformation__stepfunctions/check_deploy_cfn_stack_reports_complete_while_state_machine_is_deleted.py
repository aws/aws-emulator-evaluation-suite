"""deploy-cfn-stack-reports-complete-while-state-machine-is-deleted."""
from __future__ import annotations

import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "deploy-cfn-stack-reports-complete-while-state-machine-is-deleted"
GROUP = "deploy-environment-fidelity"
SERVICES = ["cloudformation", "stepfunctions"]


@tags("axis:rejection", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack whose state machine was deleted out of band still reports CREATE_COMPLETE for the stack
    and the resource, while Step Functions reports StateMachineDoesNotExist for the same ARN.
    CloudFormation reports the last deployment outcome, not whether the resource still exists.
    """
    est = _deploy(ctx)
    arn = est["outputs"]["StateMachineArn"]
    sm_name = est["outputs"]["StateMachineName"]

    before = _resources(ctx, est["stack"])
    assert before["TaskOrchestrator"][2] == arn, (
        f"the stack's physical id for the state machine is {before['TaskOrchestrator'][2]!r}, but its "
        f"output names {arn!r} — the two must be one identity"
    )
    assert ctx.client("stepfunctions").describe_state_machine(
        stateMachineArn=arn
    )["name"] == sm_name, (
        f"the deployed state machine does not describe as {sm_name!r} before the delete, so the "
        f"refusal below would not be a change"
    )

    _delete_state_machine_and_wait(ctx, arn)

    # the claim: CloudFormation's view did not move
    assert _stack_status(ctx, est["stack"]) == "CREATE_COMPLETE", (
        f"the stack reports {_stack_status(ctx, est['stack'])!r} after an out-of-band delete of one of "
        f"its resources; CloudFormation reports the last DEPLOYMENT outcome and must not react"
    )
    after = _resources(ctx, est["stack"])
    assert after["TaskOrchestrator"][1] == "CREATE_COMPLETE", (
        f"the stack lists the deleted state machine as {after['TaskOrchestrator'][1]!r}, expected "
        f"CREATE_COMPLETE — the resource status records the deployment, not the resource"
    )
    assert after["TaskOrchestrator"][2] == arn, (
        f"the stack's physical id for the deleted resource changed to "
        f"{after['TaskOrchestrator'][2]!r}; a stale view keeps the id it recorded"
    )

    # ...and Step Functions' view did
    got = _absent(
        lambda: ctx.client("stepfunctions").describe_state_machine(stateMachineArn=arn)
    )
    assert got == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{arn}'"), (
        f"describe on the ARN CloudFormation still claims to manage returned {got!r}, expected "
        f"StateMachineDoesNotExist naming that ARN"
    )

    # Positive controls: the sibling resources still exist, so the stale view is about ONE resource.
    role_name = est["outputs"]["StateMachineRoleName"]
    assert ctx.client("iam").get_role(RoleName=role_name)["Role"]["RoleName"] == role_name, (
        f"the stack's IAM role {role_name!r} is also gone, so the stack's whole view is stale and the "
        f"assertion above says nothing about the state machine specifically"
    )
    groups = [g["logGroupName"] for g in ctx.client("logs").describe_log_groups(
        logGroupNamePrefix=est["log_group"])["logGroups"]]
    assert est["log_group"] in groups, (
        f"the stack's log group {est['log_group']!r} is not in {groups!r}; the other two resources "
        f"must still exist for the disagreement to be about one of them"
    )

    # The SAME synchronous, single-resource drift check that would have reported the state machine
    # DELETED reports the untouched role IN_SYNC — the operation itself is not biased toward reporting
    # drift, only the one resource actually gone is.
    role_drift = ctx.client("cloudformation").detect_stack_resource_drift(
        StackName=est["stack"], LogicalResourceId="StateMachineRole"
    )["StackResourceDrift"]
    assert role_drift["StackResourceDriftStatus"] == "IN_SYNC", (
        f"the untouched role's single-resource drift check reports "
        f"{role_drift['StackResourceDriftStatus']!r}, expected IN_SYNC"
    )

    assert est["destroy"]() == 0, (
        "deleting the stack did not reach DELETE_COMPLETE — CloudFormation must tolerate a resource "
        "that has already been removed out of band"
    )
    gone = _absent(
        lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
    )
    assert gone == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
        f"CloudFormation still describes resources for the deleted stack {est['stack']!r}: {gone!r}"
    )


_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfn-state-machine-drift" / "template.json"

_STACK_TERMINAL = (
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "GONE",
)
_STACK_DEADLINE_S = 600.0


def _gone_ok(fn) -> None:
    """Run a delete; ResourceNotFoundException is success (the stack delete already took it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        return ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0][
            "StackStatus"
        ]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise


def _absent(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check — for asserting an
    ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy(ctx) -> dict:
    """Deploy the template. The stack delete is registered BEFORE the create so an interrupted create
    is still torn down; physical names are unique so concurrent stacks do not collide.
    """
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-sfnstack-")
    sm_name = ctx.unique_name("sim2real-scn-sm-")
    role_name = ctx.unique_name("sim2real-scn-smrole-")
    log_group = "/aws/vendedlogs/states/" + ctx.unique_name("sim2real-scn-sm-")
    state = {"deleted": None}

    def _destroy() -> int:
        """Delete the stack once; later calls return the recorded outcome."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _destroy_net() -> None:
        """A failed or timed-out delete raises, so the leak is reported."""
        if _destroy() != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_destroy_net)
    ctx.on_cleanup(lambda: _gone_ok(lambda: ctx.client("logs").delete_log_group(
        logGroupName=log_group)))
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_NAMED_IAM"],
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
        Parameters=[
            {"ParameterKey": "StateMachineName", "ParameterValue": sm_name},
            {"ParameterKey": "RoleName", "ParameterValue": role_name},
            {"ParameterKey": "LogGroupName", "ParameterValue": log_group},
        ],
    )
    # Poll for ANY terminal state, then assert on success: waiting only for CREATE_COMPLETE spends the
    # whole budget hiding the status that explains a failure.
    status = _poll(lambda: _stack_status(ctx, stack), lambda s: s in _STACK_TERMINAL,
                   timeout_s=_STACK_DEADLINE_S,
                   description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "outputs": outs, "log_group": log_group, "destroy": _destroy}


def _resources(ctx, stack: str) -> dict:
    """Logical id -> (type, status, physical id). PAGINATED via the list API, because
    DescribeStackResources caps at 100 and a stack that grew past it would silently truncate."""
    out: dict[str, tuple[str, str, str]] = {}
    for page in ctx.client("cloudformation").get_paginator("list_stack_resources").paginate(
        StackName=stack
    ):
        for r in page["StackResourceSummaries"]:
            out[r["LogicalResourceId"]] = (
                r["ResourceType"], r["ResourceStatus"], r.get("PhysicalResourceId", ""),
            )
    return out


def _delete_state_machine_and_wait(ctx, arn: str) -> None:
    """The out-of-band delete the scenario injects, and the wait that makes it observable."""
    from botocore.exceptions import ClientError

    sfn = ctx.client("stepfunctions")
    sfn.delete_state_machine(stateMachineArn=arn)

    def _code():
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        return None

    got = _poll(_code, lambda c: c is not None, timeout_s=300.0, interval_s=3.0,
                description=f"{arn} stops answering DescribeStateMachine")
    expected = ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{arn}'")
    assert got == expected, (
        f"the deleted state machine's describe returned {got!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
