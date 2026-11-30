"""pipeline-executions-list-newest-execution-in-creation-order."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipeline-executions-list-newest-execution-in-creation-order"
GROUP = "pagination"
SERVICES = ["sagemaker"]

_DONE = ("Succeeded", "Failed", "Stopped")


def _budget(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the check's remaining time less ``reserve_s``
    but never under 5 s; ``cap_s`` when the check runs without a budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - reserve_s))


def _definition() -> str:
    return json.dumps({
        "Version": "2020-12-01",
        "Parameters": [{"Name": "Label", "Type": "String", "DefaultValue": "none"}],
        "Steps": [{
            "Name": "Noop",
            "Type": "Condition",
            "Arguments": {
                "Conditions": [{"Type": "Equals", "LeftValue": {"Get": "Parameters.Label"},
                                "RightValue": "match"}],
                "IfSteps": [],
                "ElseSteps": [],
            },
        }],
    })


def _ignore_missing(fn, code: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _settle(sm, arn: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        st = sm.describe_pipeline_execution(PipelineExecutionArn=arn)["PipelineExecutionStatus"]
        if st in _DONE:
            return st
        if time.monotonic() > deadline:
            raise AssertionError(f"execution stayed {st!r} for {budget_s:.0f}s")
        time.sleep(2)


def _teardown_pipeline(sm, name: str, budget_s: float) -> None:
    for page in sm.get_paginator("list_pipeline_executions").paginate(PipelineName=name):
        for s in page["PipelineExecutionSummaries"]:
            _settle(sm, s["PipelineExecutionArn"], budget_s)
    _ignore_missing(lambda: sm.delete_pipeline(PipelineName=name), "ResourceNotFound")
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            sm.describe_pipeline(PipelineName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipeline {name!r} was not gone after delete")


def _ordered(sm, pipeline: str, order: str) -> list[str]:
    arns: list[str] = []
    for page in sm.get_paginator("list_pipeline_executions").paginate(
        PipelineName=pipeline, SortBy="CreationTime", SortOrder=order
    ):
        arns.extend(s["PipelineExecutionArn"] for s in page["PipelineExecutionSummaries"])
    return arns


def _until_listed(sm, pipeline: str, want: list[str], budget_s: float) -> list[str]:
    """Poll the Descending listing until it holds ``want``: a new execution may list late."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _ordered(sm, pipeline, "Descending")
        if set(want) <= set(got) or time.monotonic() > deadline:
            return got
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListPipelineExecutions lists an execution started just before, sorted by CreationTime:
    newest first when Descending, oldest first when Ascending, each with its display name."""
    sm = ctx.client("sagemaker")
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-plord-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=role: _ignore_missing(lambda: iam.delete_role(RoleName=n), "NoSuchEntity"))

    pipeline = ctx.unique_name("sim2real-plord-")
    for attempt in range(10):
        try:
            sm.create_pipeline(PipelineName=pipeline, PipelineDefinition=_definition(),
                               RoleArn=role_arn, Tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            # The role is new; SageMaker may not be able to assume it for a few seconds.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda n=pipeline: _teardown_pipeline(sm, n, _budget(ctx, 120.0)))

    older = sm.start_pipeline_execution(
        PipelineName=pipeline, PipelineExecutionDisplayName="older-run",
    )["PipelineExecutionArn"]
    status = _settle(sm, older, _budget(ctx, 240.0))
    assert status == "Succeeded", f"the first execution ended {status!r}, expected 'Succeeded'"

    newer = sm.start_pipeline_execution(
        PipelineName=pipeline, PipelineExecutionDisplayName="newer-run",
    )["PipelineExecutionArn"]
    assert newer != older, "two StartPipelineExecution calls returned the same execution ARN"

    desc = _until_listed(sm, pipeline, [older, newer], 60.0)
    assert desc == [newer, older], (
        f"Descending by CreationTime must list the newer then the older execution; got "
        f"{['newer' if a == newer else 'older' if a == older else 'other' for a in desc]!r}"
    )
    asc = _ordered(sm, pipeline, "Ascending")
    assert asc == [older, newer], (
        f"Ascending by CreationTime must list the older then the newer execution; got "
        f"{['newer' if a == newer else 'older' if a == older else 'other' for a in asc]!r}"
    )

    summaries = {
        s["PipelineExecutionArn"]: s
        for s in sm.list_pipeline_executions(PipelineName=pipeline)["PipelineExecutionSummaries"]
    }
    names = {a: summaries[a].get("PipelineExecutionDisplayName") for a in (older, newer)}
    assert names == {older: "older-run", newer: "newer-run"}, (
        f"listed display names {sorted(names.values())!r} != ['newer-run', 'older-run']"
    )
    assert summaries[older]["StartTime"] <= summaries[newer]["StartTime"], (
        f"the newer execution's StartTime {summaries[newer]['StartTime'].isoformat()} precedes "
        f"the older one's {summaries[older]['StartTime'].isoformat()}"
    )
    _settle(sm, newer, _budget(ctx, 240.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
