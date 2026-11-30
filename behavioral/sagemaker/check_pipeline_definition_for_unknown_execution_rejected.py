"""pipeline-definition-for-unknown-execution-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipeline-definition-for-unknown-execution-rejected"
GROUP = "pipelines"
SERVICES = ["sagemaker"]

_FIRST_STEP = "CheckBefore"
_SECOND_STEP = "CheckAfter"
#: Every terminal execution status; only the teardown drain exits on any of them.
_TERMINAL = ("Succeeded", "Failed", "Stopped")
#: An execution id no StartPipelineExecution of this check's own pipeline ever returned.
_NEVER_STARTED_ID = "n0executi0n0"


def _budget(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the check's remaining time less ``reserve_s``
    but never under 5 s; ``cap_s`` when the check runs without a budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - reserve_s))


def _definition(step_name: str, floor: int) -> str:
    """A single Condition step with empty branches, so an execution needs no compute."""
    return json.dumps({
        "Version": "2020-12-01",
        "Parameters": [{"Name": "Level", "Type": "Integer", "DefaultValue": 5}],
        "Steps": [{
            "Name": step_name,
            "Type": "Condition",
            "Arguments": {
                "Conditions": [{
                    "Type": "GreaterThan",
                    "LeftValue": {"Get": "Parameters.Level"},
                    "RightValue": floor,
                }],
                "IfSteps": [],
                "ElseSteps": [],
            },
        }],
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


def _poll(ctx, read, done, what: str, cap_s: float = 200.0):
    """Read until ``done(result)``, bounded by the check's remaining budget; raise on timeout."""
    budget_s = _budget(ctx, cap_s, 20.0)
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {result!r}")
        time.sleep(pause)
        pause = min(2.0, pause * 1.5)


def _step_names(definition: str) -> list:
    return [s["Name"] for s in json.loads(definition)["Steps"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DescribePipelineDefinitionForExecution answers the definition an execution started with, even
    after UpdatePipeline replaces it, and refuses an execution ARN of the same pipeline never started.
    """
    sm = ctx.client("sagemaker")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-behav-smdef-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_shape = rf"^arn:aws:iam::{re.escape(ctx.account)}:role/{re.escape(role_name)}$"
    assert re.fullmatch(role_shape, role_arn), (
        f"CreateRole must answer the role's ARN ({role_shape}); got {role_arn!r}"
    )

    pipeline = ctx.unique_name("sim2real-behav-smdef-")
    # A freshly created role can be refused until it propagates; bounded backoff.
    for attempt in range(8):
        try:
            created = sm.create_pipeline(
                PipelineName=pipeline,
                PipelineDefinition=_definition(_FIRST_STEP, 1),
                RoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    pipeline_arn = created["PipelineArn"]
    pipeline_shape = (
        rf"^arn:aws:sagemaker:{re.escape(ctx.region)}:{re.escape(ctx.account)}:pipeline/"
        rf"{re.escape(pipeline)}$"
    )
    assert re.fullmatch(pipeline_shape, pipeline_arn), (
        f"CreatePipeline must answer the pipeline's ARN ({pipeline_shape}); got {pipeline_arn!r}"
    )

    def _end_runs_then_delete() -> None:
        # Running executions still use the role; let each end before the pipeline goes.
        for page in sm.get_paginator("list_pipeline_executions").paginate(PipelineName=pipeline):
            for summary in page["PipelineExecutionSummaries"]:
                arn = summary["PipelineExecutionArn"]
                _poll(
                    ctx,
                    lambda a=arn: sm.describe_pipeline_execution(PipelineExecutionArn=a),
                    lambda d: d["PipelineExecutionStatus"] in _TERMINAL,
                    f"execution {arn} terminal before delete",
                    cap_s=120.0,
                )
        sm.delete_pipeline(PipelineName=pipeline)

    ctx.on_cleanup(_teardown(_end_runs_then_delete, "ResourceNotFound"))

    def _run_once() -> str:
        arn = sm.start_pipeline_execution(PipelineName=pipeline)["PipelineExecutionArn"]
        assert re.fullmatch(rf"{re.escape(pipeline_arn)}/execution/[a-z0-9]+", arn), (
            f"StartPipelineExecution must answer an execution ARN under {pipeline_arn}; got {arn!r}"
        )
        # A lone Condition step with empty branches succeeds.
        _poll(
            ctx,
            lambda: sm.describe_pipeline_execution(PipelineExecutionArn=arn),
            lambda d: d["PipelineExecutionStatus"] == "Succeeded",
            "PipelineExecutionStatus Succeeded",
        )
        return arn

    first = _run_once()
    sm.update_pipeline(PipelineName=pipeline, PipelineDefinition=_definition(_SECOND_STEP, 2))
    current = _step_names(sm.describe_pipeline(PipelineName=pipeline)["PipelineDefinition"])
    assert current == [_SECOND_STEP], (
        f"DescribePipeline after UpdatePipeline must answer the new definition's steps "
        f"[{_SECOND_STEP!r}]; got {current!r}"
    )
    second = _run_once()

    for arn, want in ((first, _FIRST_STEP), (second, _SECOND_STEP)):
        answer = sm.describe_pipeline_definition_for_execution(PipelineExecutionArn=arn)
        names = _step_names(answer["PipelineDefinition"])
        assert names == [want], (
            f"the definition recorded for execution {arn} must hold the steps it started with, "
            f"[{want!r}]; got {names!r}"
        )

    missing = f"{pipeline_arn}/execution/{_NEVER_STARTED_ID}"
    got = _refusal(lambda: sm.describe_pipeline_definition_for_execution(PipelineExecutionArn=missing))
    quoted = got[1].split("'")[1] if got[1].count("'") == 2 else ""
    quoted_shape = (
        rf"^arn:aws:sagemaker:{re.escape(ctx.region)}:[0-9]{{12}}:pipeline/[A-Za-z0-9-]+"
        rf"/execution/{_NEVER_STARTED_ID}$"
    )
    assert re.fullmatch(quoted_shape, quoted), (
        f"the refusal must quote the requested execution ARN ({quoted_shape}); got message {got[1]!r}"
    )
    expected = ("ResourceNotFound", f"Pipeline execution '{quoted}' does not exist.")
    assert got == expected, (
        f"an execution ARN of an existing pipeline that was never started: expected "
        f"{expected!r}, got {got!r}"
    )

    listed = {
        s["PipelineExecutionArn"]
        for page in sm.get_paginator("list_pipeline_executions").paginate(PipelineName=pipeline)
        for s in page["PipelineExecutionSummaries"]
    }
    assert listed == {first, second}, (
        f"the refused read must create nothing: the pipeline must list exactly its two started "
        f"executions; got {len(listed)} execution(s), missing ARN present: {missing in listed}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
