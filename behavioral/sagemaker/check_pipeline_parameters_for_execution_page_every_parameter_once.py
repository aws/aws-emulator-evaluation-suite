"""pipeline-parameters-for-execution-page-every-parameter-once."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipeline-parameters-for-execution-page-every-parameter-once"
GROUP = "pagination"
SERVICES = ["sagemaker"]

#: Five declared String parameters, paged two at a time: pages of 2, 2 and 1.
_NAMES = ["Alpha", "Bravo", "Charlie", "Delta", "Echo"]
_PAGE = 2
_TERMINAL = ("Succeeded", "Failed", "Stopped")


def _budget(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the check's remaining time less ``reserve_s``
    but never under 5 s; ``cap_s`` when the check runs without a budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - reserve_s))


def _definition() -> str:
    """A definition whose one Condition step reads a parameter and has no branch steps."""
    return json.dumps({
        "Version": "2020-12-01",
        "Parameters": [
            {"Name": n, "Type": "String", "DefaultValue": f"default-{n.lower()}"} for n in _NAMES
        ],
        "Steps": [{
            "Name": "Gate",
            "Type": "Condition",
            "Arguments": {
                "Conditions": [{
                    "Type": "Equals",
                    "LeftValue": {"Get": f"Parameters.{_NAMES[0]}"},
                    "RightValue": "never-matches",
                }],
                "IfSteps": [],
                "ElseSteps": [],
            },
        }],
    })


def _gone(fn, code: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return
        raise


def _role(ctx) -> str:
    """A role only SageMaker may assume; the Condition step it runs needs no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-plpg-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _gone(lambda: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _wait_terminal(sm, arn: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = sm.describe_pipeline_execution(PipelineExecutionArn=arn)["PipelineExecutionStatus"]
        if status in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_pipeline(sm, name: str, budget_s: float) -> None:
    """Let every execution finish, delete the pipeline, and wait until it no longer resolves."""
    pages = sm.get_paginator("list_pipeline_executions").paginate(PipelineName=name)
    for page in pages:
        for s in page["PipelineExecutionSummaries"]:
            _wait_terminal(sm, s["PipelineExecutionArn"], budget_s)
    _gone(lambda: sm.delete_pipeline(PipelineName=name), "ResourceNotFound")
    deadline = time.monotonic() + budget_s
    for _ in range(30):
        try:
            sm.describe_pipeline(PipelineName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        if time.monotonic() > deadline:
            break
        time.sleep(2)
    raise AssertionError(f"pipeline {name!r} still resolves after its delete")


def _create_pipeline(ctx, sm, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-plpg-")
    # The new role may not be assumable for a few seconds; bounded retry on first use.
    for attempt in range(10):
        try:
            sm.create_pipeline(
                PipelineName=name, PipelineDefinition=_definition(), RoleArn=role_arn,
                PipelineDescription="sim2real parameter paging",
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda n=name: _drop_pipeline(sm, n, _budget(ctx, 120.0)))
    return name


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging ListPipelineParametersForExecution two at a time returns every parameter the
    execution resolved exactly once, with the value it was started with, and the last page
    carries no NextToken."""
    sm = ctx.client("sagemaker")
    pipeline = _create_pipeline(ctx, sm, _role(ctx))
    values = {n: ctx.unique_name(f"v-{n.lower()}-") for n in _NAMES}
    arn = sm.start_pipeline_execution(
        PipelineName=pipeline,
        PipelineParameters=[{"Name": n, "Value": v} for n, v in values.items()],
    )["PipelineExecutionArn"]
    status = _wait_terminal(sm, arn, _budget(ctx, 240.0))
    assert status == "Succeeded", f"a branchless Condition step must succeed; got {status!r}"

    whole = sm.list_pipeline_parameters_for_execution(PipelineExecutionArn=arn, MaxResults=100)
    assert "NextToken" not in whole, (
        f"all {len(_NAMES)} parameters fit one page of 100, yet a NextToken came back"
    )
    whole_map = {p["Name"]: p["Value"] for p in whole["PipelineParameters"]}
    assert whole_map == values, f"one-page listing {whole_map!r} != started values {values!r}"

    sizes: list[int] = []
    paged: list[tuple[str, str]] = []
    token = None
    for _ in range(len(_NAMES) + 1):
        kwargs = {"PipelineExecutionArn": arn, "MaxResults": _PAGE}
        if token:
            kwargs["NextToken"] = token
        page = sm.list_pipeline_parameters_for_execution(**kwargs)
        sizes.append(len(page["PipelineParameters"]))
        paged.extend((p["Name"], p["Value"]) for p in page["PipelineParameters"])
        token = page.get("NextToken")
        if not token:
            break
    else:
        raise AssertionError(f"paging never ended after {len(sizes)} pages of {_PAGE}")

    assert sizes == [2, 2, 1], f"pages of MaxResults={_PAGE} over 5 parameters had sizes {sizes!r}"
    names = [n for n, _ in paged]
    assert len(names) == len(set(names)), f"a parameter repeated across pages: {names!r}"
    assert dict(paged) == values, f"paged parameters {dict(paged)!r} != started values {values!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
