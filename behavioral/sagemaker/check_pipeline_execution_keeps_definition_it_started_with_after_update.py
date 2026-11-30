"""pipeline-execution-keeps-definition-it-started-with-after-update."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "pipeline-execution-keeps-definition-it-started-with-after-update"
GROUP = "state-machine"
SERVICES = ["sagemaker"]

#: Bounded wait for a pipeline with no compute to reach a terminal status.
_RUN_BUDGET_S = 180.0
#: Bounded window for a new execution role to become usable by SageMaker.
_ROLE_READY_S = 120.0
_TERMINAL = ("Succeeded", "Failed", "Stopped")


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribePipelineDefinitionForExecution returns the definition an execution started with:
    after UpdatePipeline, the earlier execution still reports the old steps and marker, the later
    one the new ones, and DescribePipeline only the new one."""
    sm = ctx.client("sagemaker")
    role_arn = _execution_role(ctx)
    first_marker = ctx.unique_name("first-")
    second_marker = ctx.unique_name("second-")
    pipeline = _make_pipeline(ctx, sm, role_arn, _definition("OriginalGate", first_marker))

    early_arn = _start(sm, pipeline, "early")
    _assert_execution_arn(ctx, role_arn, pipeline, early_arn)
    early = _await_end(ctx, sm, early_arn)
    assert early["PipelineExecutionStatus"] == "Succeeded", (
        f"a condition with two empty branches must succeed; got "
        f"{early['PipelineExecutionStatus']!r}"
    )

    updated = sm.update_pipeline(
        PipelineName=pipeline,
        PipelineDefinition=_definition("RevisedGate", second_marker),
        RoleArn=role_arn,
    )
    assert updated["PipelineArn"].endswith(f":pipeline/{pipeline}"), (
        f"UpdatePipeline must return the pipeline's own ARN; got {updated['PipelineArn']!r}"
    )
    late_arn = _start(sm, pipeline, "late")
    _assert_execution_arn(ctx, role_arn, pipeline, late_arn)
    assert late_arn != early_arn, "two StartPipelineExecution calls must mint distinct executions"
    late = _await_end(ctx, sm, late_arn)
    assert late["PipelineExecutionStatus"] == "Succeeded", (
        f"the revised definition must also succeed; got {late['PipelineExecutionStatus']!r}"
    )

    early_def = _shape(sm.describe_pipeline_definition_for_execution(
        PipelineExecutionArn=early_arn)["PipelineDefinition"])
    late_def = _shape(sm.describe_pipeline_definition_for_execution(
        PipelineExecutionArn=late_arn)["PipelineDefinition"])
    current_def = _shape(sm.describe_pipeline(PipelineName=pipeline)["PipelineDefinition"])

    assert early_def == (["OriginalGate"], first_marker), (
        f"the execution started before the update must report the original definition "
        f"(step 'OriginalGate', marker {first_marker!r}); got {early_def!r}"
    )
    assert late_def == (["RevisedGate"], second_marker), (
        f"the execution started after the update must report the revised definition "
        f"(step 'RevisedGate', marker {second_marker!r}); got {late_def!r}"
    )
    assert current_def == late_def, (
        f"DescribePipeline must hold only the revised definition; got {current_def!r}"
    )

    # The steps each execution actually ran agree with the definition it reports.
    early_ran = _ran(sm, early_arn)
    late_ran = _ran(sm, late_arn)
    assert early_ran == ["OriginalGate"], (
        f"the earlier execution must have run only 'OriginalGate'; got {early_ran!r}"
    )
    assert late_ran == ["RevisedGate"], (
        f"the later execution must have run only 'RevisedGate'; got {late_ran!r}"
    )


def _assert_execution_arn(ctx, role_arn: str, pipeline: str, arn: str) -> None:
    """The ARN StartPipelineExecution minted names this Region, account and pipeline."""
    partition = role_arn.split(":")[1]
    shape = (
        rf"arn:{re.escape(partition)}:sagemaker:{re.escape(ctx.region)}:{ctx.account}:"
        rf"pipeline/{re.escape(pipeline.lower())}/execution/[a-z0-9]+"
    )
    assert re.fullmatch(shape, arn), (
        f"an execution ARN must name the pipeline it ran in this Region and account, then the "
        f"execution id; got {len(arn.split(':'))} colon-separated fields, resource {arn.count('/')} "
        f"slashes deep"
    )


def _definition(step: str, marker: str) -> str:
    return json.dumps({
        "Version": "2020-12-01",
        "Parameters": [{"Name": "Marker", "Type": "String", "DefaultValue": marker}],
        "Steps": [{
            "Name": step,
            "Type": "Condition",
            "Arguments": {
                "Conditions": [{
                    "Type": "Equals",
                    "LeftValue": {"Get": "Parameters.Marker"},
                    "RightValue": marker,
                }],
                "IfSteps": [],
                "ElseSteps": [],
            },
        }],
    })


def _shape(definition: str) -> tuple:
    """(step names, the Marker parameter's default) of a pipeline definition document."""
    doc = json.loads(definition)
    defaults = {p["Name"]: p.get("DefaultValue") for p in doc["Parameters"]}
    return [s["Name"] for s in doc["Steps"]], defaults.get("Marker")


def _token(ctx, label: str) -> str:
    # ClientRequestToken is 32 to 128 characters.
    return (ctx.unique_name(f"defn-{label}-") + "-" + "0" * 32)[:64]


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-smdefn-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sagemaker.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return role["Arn"]


def _make_pipeline(ctx, sm, role_arn: str, definition: str) -> str:
    name = ctx.unique_name("sim2real-smdefn-pl-")[:80]
    deadline = time.monotonic() + _ROLE_READY_S
    delay = 1.0
    for _attempt in range(10):
        try:
            sm.create_pipeline(
                PipelineName=name,
                PipelineDefinition=definition,
                RoleArn=role_arn,
                ClientRequestToken=_token(ctx, "create"),
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # A just-created role can take a moment before SageMaker may assume it.
            if exc.response["Error"]["Code"] != "ValidationException" or (
                    time.monotonic() >= deadline):
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    else:
        raise AssertionError(f"CreatePipeline did not accept the new role within {_ROLE_READY_S}s")
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_pipeline(PipelineName=name, ClientRequestToken=_token(ctx, "del")),
        "ResourceNotFound"))
    return name


def _start(sm, pipeline: str, label: str) -> str:
    return sm.start_pipeline_execution(
        PipelineName=pipeline,
        ClientRequestToken=(f"start-{label}-" + "0" * 40)[:40] + str(time.time_ns())[-12:],
    )["PipelineExecutionArn"]


def _await_end(ctx, sm, arn: str) -> dict:
    """Poll the execution to a terminal status within the check's remaining time."""
    budget_s = min(_RUN_BUDGET_S, _wait_budget(ctx, 60))
    deadline = time.monotonic() + budget_s
    while True:
        desc = sm.describe_pipeline_execution(PipelineExecutionArn=arn)
        if desc["PipelineExecutionStatus"] in _TERMINAL:
            return desc
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"execution did not settle within {budget_s:.0f}s; last status "
                f"{desc['PipelineExecutionStatus']!r}")
        time.sleep(2)


def _ran(sm, arn: str) -> list:
    """Sorted names of the steps the execution ran."""
    names: list = []
    for page in sm.get_paginator("list_pipeline_execution_steps").paginate(
            PipelineExecutionArn=arn):
        names.extend(s["StepName"] for s in page["PipelineExecutionSteps"])
    return sorted(names)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
