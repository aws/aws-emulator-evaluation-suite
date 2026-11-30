"""pipeline-parameters-for-execution-list-values-of-execution-just-started."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipeline-parameters-for-execution-list-values-of-execution-just-started"
GROUP = "pagination"
SERVICES = ["sagemaker"]

_DEFAULTS = {"Region": "default-region", "Stage": "default-stage", "Tier": "default-tier"}
_TERMINAL = ("Succeeded", "Failed", "Stopped")


def _budget(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the check's remaining time less ``reserve_s``
    but never under 5 s; ``cap_s`` when the check runs without a budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - reserve_s))


def _definition() -> str:
    """Three String parameters and one Condition step with no branch steps."""
    return json.dumps({
        "Version": "2020-12-01",
        "Parameters": [
            {"Name": k, "Type": "String", "DefaultValue": v} for k, v in _DEFAULTS.items()
        ],
        "Steps": [{
            "Name": "Check",
            "Type": "Condition",
            "Arguments": {
                "Conditions": [{
                    "Type": "Equals",
                    "LeftValue": {"Get": "Parameters.Stage"},
                    "RightValue": "unreachable",
                }],
                "IfSteps": [],
                "ElseSteps": [],
            },
        }],
    })


def _tolerate(fn, code: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _pipeline_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-plrw-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    resp = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _tolerate(lambda: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return resp["Role"]["Arn"]


def _terminal(sm, arn: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        st = sm.describe_pipeline_execution(PipelineExecutionArn=arn)["PipelineExecutionStatus"]
        if st in _TERMINAL:
            return st
        if time.monotonic() > deadline:
            raise AssertionError(f"execution not terminal after {budget_s:.0f}s: {st!r}")
        time.sleep(2)


def _remove_pipeline(sm, name: str, budget_s: float) -> None:
    """Executions reach a terminal state first; then the pipeline is deleted and confirmed gone."""
    for page in sm.get_paginator("list_pipeline_executions").paginate(PipelineName=name):
        for summary in page["PipelineExecutionSummaries"]:
            _terminal(sm, summary["PipelineExecutionArn"], budget_s)
    _tolerate(lambda: sm.delete_pipeline(PipelineName=name), "ResourceNotFound")
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            sm.describe_pipeline(PipelineName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipeline {name!r} still described after delete")


def _listed(sm, arn: str) -> dict:
    out: dict = {}
    for page in sm.get_paginator("list_pipeline_parameters_for_execution").paginate(
        PipelineExecutionArn=arn
    ):
        for p in page["PipelineParameters"]:
            assert p["Name"] not in out, f"parameter {p['Name']!r} listed twice"
            out[p["Name"]] = p["Value"]
    return out


def _listed_eventually(sm, arn: str, want: dict, budget_s: float) -> dict:
    """Poll until the listing equals ``want``; a write may become visible after a moment."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _listed(sm, arn)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Right after StartPipelineExecution, ListPipelineParametersForExecution lists the values that
    execution was started with and the defaults for the rest; a second execution started with
    other values lists its own, while the first keeps its values."""
    sm = ctx.client("sagemaker")
    role_arn = _pipeline_role(ctx)
    pipeline = ctx.unique_name("sim2real-plrw-")
    for attempt in range(10):
        try:
            sm.create_pipeline(
                PipelineName=pipeline, PipelineDefinition=_definition(), RoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # A just-created role can take a few seconds to become assumable.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda n=pipeline: _remove_pipeline(sm, n, _budget(ctx, 120.0)))

    first_stage = ctx.unique_name("stage-a-")
    first = sm.start_pipeline_execution(
        PipelineName=pipeline, PipelineParameters=[{"Name": "Stage", "Value": first_stage}],
    )["PipelineExecutionArn"]
    want_first = dict(_DEFAULTS, Stage=first_stage)
    got_first = _listed_eventually(sm, first, want_first, 60.0)
    assert got_first == want_first, (
        f"first execution lists {got_first!r}; started with Stage override and defaults {want_first!r}"
    )

    second_stage = ctx.unique_name("stage-b-")
    second_tier = ctx.unique_name("tier-b-")
    second = sm.start_pipeline_execution(
        PipelineName=pipeline,
        PipelineParameters=[{"Name": "Stage", "Value": second_stage},
                            {"Name": "Tier", "Value": second_tier}],
    )["PipelineExecutionArn"]
    want_second = dict(_DEFAULTS, Stage=second_stage, Tier=second_tier)
    got_second = _listed_eventually(sm, second, want_second, 60.0)
    assert got_second == want_second, (
        f"second execution lists {got_second!r}; expected {want_second!r}"
    )

    for arn, label in ((first, "first"), (second, "second")):
        status = _terminal(sm, arn, _budget(ctx, 240.0))
        assert status == "Succeeded", f"{label} execution ended {status!r}, expected 'Succeeded'"
    again = _listed(sm, first)
    assert again == want_first, (
        f"after a second execution, the first lists {again!r} instead of its own {want_first!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
