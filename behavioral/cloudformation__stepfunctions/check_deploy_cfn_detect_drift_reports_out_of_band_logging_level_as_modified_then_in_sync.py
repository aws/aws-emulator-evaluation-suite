"""deploy-cfn-detect-drift-reports-out-of-band-logging-level-as-modified-then-in-sync."""
from __future__ import annotations

import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "deploy-cfn-detect-drift-reports-out-of-band-logging-level-as-modified-then-in-sync"
GROUP = "deploy-environment-fidelity"
SERVICES = ["cloudformation", "stepfunctions"]

#: Drift detection is asynchronous; this bounds each detection.
_DRIFT_DEADLINE_S = 600.0

_SUBJECT = "TaskOrchestrator"


@tags("axis:happy-path", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """An out-of-band UpdateStateMachine that lowers the logging level from ALL to ERROR is detected
    as MODIFIED with a NOT_EQUAL difference at /LoggingConfiguration/Level while the role and log
    group stay IN_SYNC, and setting it back to ALL makes the next detection IN_SYNC again.
    """
    est = _deploy(ctx)
    arn = est["outputs"]["StateMachineArn"]

    clean = _detect(ctx, est["stack"])
    assert (clean["stack"], clean["drifted_count"]) == ("IN_SYNC", 0), (
        f"a freshly deployed stack detects as {clean['stack']!r} with {clean['drifted_count']!r} "
        f"drifted resources, expected IN_SYNC with 0"
    )

    _set_logging_level(ctx, arn, "ERROR")
    drifted = _detect(ctx, est["stack"])
    assert drifted["resources"] == {
        "StateMachineLogGroup": "IN_SYNC",
        "StateMachineRole": "IN_SYNC",
        _SUBJECT: "MODIFIED",
    }, f"only the state machine must drift, and as MODIFIED; got {drifted['resources']!r}"
    assert drifted["differences"][_SUBJECT] == [
        ("/LoggingConfiguration/Level", "ALL", "ERROR", "NOT_EQUAL")
    ], (
        f"the drift must name exactly the logging level with expected ALL and actual ERROR; got "
        f"{drifted['differences'][_SUBJECT]!r}"
    )
    assert (drifted["stack"], drifted["drifted_count"]) == ("DRIFTED", 1), (
        f"the stack must be DRIFTED with 1 drifted resource, got "
        f"{(drifted['stack'], drifted['drifted_count'])!r}"
    )
    info = ctx.client("cloudformation").describe_stacks(
        StackName=est["stack"])["Stacks"][0]["DriftInformation"]
    assert info["StackDriftStatus"] == "DRIFTED", (
        f"DescribeStacks must record the detection result, got DriftInformation {info!r}"
    )

    # Drift is evaluated live, not latched: restoring the template's value clears it.
    _set_logging_level(ctx, arn, "ALL")
    restored = _detect(ctx, est["stack"])
    assert restored["resources"][_SUBJECT] == "IN_SYNC", (
        f"with the logging level back at ALL the state machine detects as "
        f"{restored['resources'][_SUBJECT]!r}, expected IN_SYNC"
    )
    assert (restored["stack"], restored["drifted_count"]) == ("IN_SYNC", 0), (
        f"the restored stack detects as {(restored['stack'], restored['drifted_count'])!r}"
    )
    info = ctx.client("cloudformation").describe_stacks(
        StackName=est["stack"])["Stacks"][0]["DriftInformation"]
    assert info["StackDriftStatus"] == "IN_SYNC", (
        f"DescribeStacks must record the newer IN_SYNC result, got DriftInformation {info!r}"
    )


def _detect(ctx, stack: str) -> dict:
    """Run one drift detection to completion and return its verdict at both granularities."""
    cfn = ctx.client("cloudformation")
    detection_id = cfn.detect_stack_drift(StackName=stack)["StackDriftDetectionId"]
    done = _poll(
        lambda: cfn.describe_stack_drift_detection_status(StackDriftDetectionId=detection_id),
        lambda d: d["DetectionStatus"] != "DETECTION_IN_PROGRESS",
        timeout_s=_DRIFT_DEADLINE_S, interval_s=5.0,
        description=f"drift detection {detection_id} finished",
    )
    assert done["DetectionStatus"] == "DETECTION_COMPLETE", (
        f"drift detection ended as {done['DetectionStatus']!r} "
        f"({done.get('DetectionStatusReason')!r}), so its verdict grades nothing"
    )
    # DescribeStackResourceDrifts has NO botocore paginator (get_paginator raises
    # OperationNotPageableError), so the NextToken loop is hand-rolled: the account is shared and a stack
    # that grew past one page would otherwise report a subset as the whole truth.
    drifts: dict[str, str] = {}
    diffs: dict[str, list] = {}
    token = None
    while True:
        kwargs = {"StackName": stack}
        if token:
            kwargs["NextToken"] = token
        page = cfn.describe_stack_resource_drifts(**kwargs)
        for d in page["StackResourceDrifts"]:
            drifts[d["LogicalResourceId"]] = d["StackResourceDriftStatus"]
            diffs[d["LogicalResourceId"]] = [
                (p["PropertyPath"], p["ExpectedValue"], p["ActualValue"], p["DifferenceType"])
                for p in d.get("PropertyDifferences") or []]
        token = page.get("NextToken")
        if not token:
            break
    return {
        "stack": done.get("StackDriftStatus"),
        "drifted_count": done.get("DriftedStackResourceCount"),
        "resources": drifts,
        "differences": diffs,
    }


_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfn-state-machine-drift" / "template.json"

_STACK_TERMINAL = (
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "GONE",
)
_STACK_DEADLINE_S = 600.0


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


def _absent_code(fn) -> str:
    """The error code fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy(ctx) -> dict:
    """Apply the template, registering the stack delete before the create; every physical name is
    unique so concurrent runs never collide."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-sfnstack-")
    sm_name = ctx.unique_name("sim2real-scn-sm-")
    role_name = ctx.unique_name("sim2real-scn-smrole-")
    log_group = "/aws/vendedlogs/states/" + ctx.unique_name("sim2real-scn-sm-")
    state = {"deleted": None}

    def _destroy() -> int:
        """Idempotent-once by STATE, so the net below is still a real destroy for the check lint."""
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
        """The teardown: a stack that does not reach DELETE_COMPLETE raises."""
        if _destroy() != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    def _delete_log_group() -> None:
        """Backstop for the stack's log group; only its own not-found means it is gone."""
        from botocore.exceptions import ClientError

        try:
            ctx.client("logs").delete_log_group(logGroupName=log_group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    # Registered first so it runs after the stack delete.
    ctx.on_cleanup(_delete_log_group)
    ctx.on_cleanup(_destroy_net)
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_NAMED_IAM"],
        Tags=[{"Key": "sim2real:managed", "Value": "true"}, {"Key": "sim2real", "Value": CHECK}],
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


def _set_logging_level(ctx, arn: str, level: str) -> None:
    """Change only the state machine's logging level out of band, keeping its destination."""
    sfn = ctx.client("stepfunctions")
    current = sfn.describe_state_machine(stateMachineArn=arn)["loggingConfiguration"]
    sfn.update_state_machine(stateMachineArn=arn, loggingConfiguration={
        "level": level, "includeExecutionData": current["includeExecutionData"],
        "destinations": current["destinations"]})
    got = _poll(lambda: sfn.describe_state_machine(stateMachineArn=arn)["loggingConfiguration"],
                lambda c: c["level"] == level, timeout_s=60.0, interval_s=3.0,
                description=f"{arn} reports logging level {level}")
    assert got["level"] == level, f"the state machine reports logging level {got['level']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
