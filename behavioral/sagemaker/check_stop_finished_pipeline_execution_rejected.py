"""stop-finished-pipeline-execution-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-finished-pipeline-execution-rejected"
GROUP = "pipelines"
SERVICES = ["sagemaker"]

#: Condition steps each nested in the previous one's IfSteps, so an execution is still Executing
#: right after it starts.
_STEPS = [f"Gate{i:02d}" for i in range(12)]
#: Every terminal execution status; only the teardown drain exits on any of them.
_TERMINAL = ("Succeeded", "Failed", "Stopped")
_STOP_REFUSED = "status 'Succeeded'. Only pipelines with 'Executing' status can be stopped."


def _budget(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the check's remaining time less ``reserve_s``
    but never under 5 s; ``cap_s`` when the check runs without a budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - reserve_s))


def _definition() -> str:
    """Condition steps on a constant, each true and running the next as its only IfStep: the chain
    needs no compute, takes several seconds and succeeds.
    """
    nested: list = []
    for name in reversed(_STEPS):
        nested = [{
            "Name": name,
            "Type": "Condition",
            "Arguments": {
                "Conditions": [{
                    "Type": "GreaterThanOrEqualTo",
                    "LeftValue": {"Get": "Parameters.Threshold"},
                    "RightValue": 1,
                }],
                "IfSteps": nested,
                "ElseSteps": [],
            },
        }]
    return json.dumps({
        "Version": "2020-12-01",
        "Parameters": [{"Name": "Threshold", "Type": "Integer", "DefaultValue": 3}],
        "Steps": nested,
    })


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what: str, cap_s: float = 240.0):
    """Poll ``read()`` until ``done(result)``; the wait is bounded by the check's remaining budget."""
    budget_s = _budget(ctx, cap_s, 20.0)
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {result!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 1.5)


def _create_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-smstop-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    role_shape = rf"^arn:aws:iam::{re.escape(ctx.account)}:role/{re.escape(name)}$"
    assert re.fullmatch(role_shape, arn), f"CreateRole must answer the role's ARN ({role_shape}); got {arn!r}"
    return arn


def _create_pipeline(ctx, sm, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-behav-smstop-")
    # A role created moments ago may not be assumable yet; retry a bounded number of times.
    for attempt in range(8):
        try:
            sm.create_pipeline(
                PipelineName=name,
                PipelineDefinition=_definition(),
                RoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))

    def _drain_then_delete() -> None:
        # An execution still running keeps using the role; wait for each to end before the delete.
        pages = sm.get_paginator("list_pipeline_executions").paginate(PipelineName=name)
        for page in pages:
            for summary in page["PipelineExecutionSummaries"]:
                arn = summary["PipelineExecutionArn"]
                _wait(
                    ctx,
                    lambda a=arn: sm.describe_pipeline_execution(PipelineExecutionArn=a),
                    lambda d: d["PipelineExecutionStatus"] in _TERMINAL,
                    f"execution {arn} terminal before delete",
                    cap_s=120.0,
                )
        sm.delete_pipeline(PipelineName=name)

    ctx.on_cleanup(_teardown(_drain_then_delete, "ResourceNotFound"))
    return name


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopPipelineExecution stops an Executing execution but refuses one that already Succeeded as
    invalid; the refused execution stays Succeeded while an update of its display name is accepted.
    """
    sm = ctx.client("sagemaker")
    role_arn = _create_role(ctx)
    pipeline = _create_pipeline(ctx, sm, role_arn)
    arn_shape = (
        rf"^arn:aws:sagemaker:{re.escape(ctx.region)}:{re.escape(ctx.account)}:pipeline/"
        rf"{re.escape(pipeline)}/execution/[a-z0-9]+$"
    )

    def _start() -> str:
        arn = sm.start_pipeline_execution(PipelineName=pipeline)["PipelineExecutionArn"]
        assert re.fullmatch(arn_shape, arn), (
            f"StartPipelineExecution must answer an execution ARN under the started pipeline "
            f"({arn_shape}); got {arn!r}"
        )
        return arn

    def _status(arn: str) -> str:
        return sm.describe_pipeline_execution(PipelineExecutionArn=arn)["PipelineExecutionStatus"]

    # Positive control: the same operation on an execution whose step chain is still running.
    stopped = _start()
    accepted = sm.stop_pipeline_execution(PipelineExecutionArn=stopped)
    assert accepted["PipelineExecutionArn"] == stopped, (
        f"StopPipelineExecution must answer the stopped execution's ARN; got {accepted!r}"
    )
    _wait(ctx, lambda: _status(stopped), lambda st: st == "Stopped", "PipelineExecutionStatus Stopped")

    finished = _start()
    _wait(ctx, lambda: _status(finished), lambda st: st == "Succeeded", "PipelineExecutionStatus Succeeded")

    got = _refusal(lambda: sm.stop_pipeline_execution(PipelineExecutionArn=finished))
    prefix = "Pipeline execution with ARN "
    quoted = got[1][len(prefix):-len(_STOP_REFUSED) - 1] if got[1].startswith(prefix) else ""
    quoted_shape = (
        rf"^arn:aws:sagemaker:{re.escape(ctx.region)}:[0-9]{{12}}:pipeline/[A-Za-z0-9-]+"
        rf"/execution/[a-z0-9]+$"
    )
    assert re.fullmatch(quoted_shape, quoted), (
        f"the refusal must quote an execution ARN ({quoted_shape}); got message {got[1]!r}"
    )
    expected = ("ValidationException", f"{prefix}{quoted} {_STOP_REFUSED}")
    assert got == expected, f"stopping a Succeeded execution: expected {expected!r}, got {got!r}"

    assert _status(finished) == "Succeeded", "a refused stop must leave the execution Succeeded"
    steps = sm.list_pipeline_execution_steps(PipelineExecutionArn=finished)["PipelineExecutionSteps"]
    statuses = {s["StepName"]: s["StepStatus"] for s in steps}
    assert statuses == {name: "Succeeded" for name in _STEPS}, (
        f"a refused stop must leave every step Succeeded; got {statuses!r}"
    )

    # On the same finished execution a metadata update is still accepted.
    label = ctx.unique_name("finished-")
    updated = sm.update_pipeline_execution(
        PipelineExecutionArn=finished, PipelineExecutionDisplayName=label
    )
    assert updated["PipelineExecutionArn"] == finished, (
        f"UpdatePipelineExecution must answer the execution's ARN; got {updated!r}"
    )
    relabelled = sm.describe_pipeline_execution(PipelineExecutionArn=finished)
    assert relabelled["PipelineExecutionDisplayName"] == label, (
        f"the accepted update must be stored: expected display name {label!r}, got "
        f"{relabelled.get('PipelineExecutionDisplayName')!r}"
    )
    assert relabelled["PipelineExecutionStatus"] == "Succeeded", (
        f"an accepted display-name update must not change the status; got "
        f"{relabelled['PipelineExecutionStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
