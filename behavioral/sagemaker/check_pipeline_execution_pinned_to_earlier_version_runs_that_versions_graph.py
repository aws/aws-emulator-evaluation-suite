"""pipeline-execution-pinned-to-earlier-version-runs-that-versions-graph."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipeline-execution-pinned-to-earlier-version-runs-that-versions-graph"
GROUP = "versioning"
SERVICES = ["sagemaker"]

_FIRST_STEP = "Origin"
_SECOND_STEP = "Revision"
_TERMINAL = ("Succeeded", "Failed", "Stopped", "CompletedWithFailures")


def _budget(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the check's remaining time less ``reserve_s``
    but never under 5 s; ``cap_s`` when the check runs without a budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - reserve_s))


def _graph(step_name: str) -> str:
    """A one-step pipeline: a Condition step that always holds and has no branches."""
    return json.dumps({
        "Version": "2020-12-01",
        "Parameters": [],
        "Steps": [{
            "Name": step_name,
            "Type": "Condition",
            "Arguments": {
                "Conditions": [{"Type": "Equals", "LeftValue": 11, "RightValue": 11}],
                "IfSteps": [],
                "ElseSteps": [],
            },
        }],
    })


def _token() -> str:
    return uuid.uuid4().hex


def _ignore_missing(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _drop_pipeline(sm, name: str) -> None:
    """Delete the pipeline, then read until it is gone so the role outlives it."""
    try:
        sm.delete_pipeline(PipelineName=name, ClientRequestToken=_token())
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise
    give_up = time.monotonic() + 90
    while True:
        try:
            sm.describe_pipeline(PipelineName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        if time.monotonic() > give_up:
            raise AssertionError(f"pipeline {name!r} is still readable 90 s after DeletePipeline")
        time.sleep(2)


def _finish(ctx, sm, arn: str) -> dict:
    """Poll one execution until its status is terminal."""
    give_up = time.monotonic() + _budget(ctx, 300.0, 90)
    while True:
        seen = sm.describe_pipeline_execution(PipelineExecutionArn=arn)
        if seen["PipelineExecutionStatus"] in _TERMINAL:
            return seen
        if time.monotonic() > give_up:
            raise AssertionError(
                f"execution still {seen['PipelineExecutionStatus']!r} when its wait ran out"
            )
        time.sleep(2)


def _assert_execution_arn(ctx, pipeline: str, arn: str) -> None:
    """An execution ARN names this account, Region and pipeline, then an execution id."""
    shape = (
        rf"arn:aws:sagemaker:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
        rf"pipeline/{re.escape(pipeline)}/execution/[a-z0-9]+"
    )
    assert re.fullmatch(shape, arn), (
        f"StartPipelineExecution must return an execution ARN under pipeline {pipeline!r}; "
        f"got one of length {len(arn)} not shaped arn:aws:sagemaker:<region>:<account>:"
        f"pipeline/<name>/execution/<id>"
    )


def _ran(sm, arn: str) -> set:
    names = set()
    for page in sm.get_paginator("list_pipeline_execution_steps").paginate(PipelineExecutionArn=arn):
        names.update(step["StepName"] for step in page["PipelineExecutionSteps"])
    return names


def _versions(sm, name: str) -> dict:
    found = {}
    for page in sm.get_paginator("list_pipeline_versions").paginate(PipelineName=name):
        for summary in page["PipelineVersionSummaries"]:
            found[summary["PipelineVersionId"]] = summary
    return found


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Updating a pipeline adds a version; an execution started with the earlier PipelineVersionId
    runs and reports that version's graph, while an unpinned one runs the latest."""
    sm = ctx.client("sagemaker")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-behav-smver-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "sagemaker.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    pipeline = ctx.unique_name("sim2real-behav-smver-")[:80]
    sm.create_pipeline(
        PipelineName=pipeline,
        PipelineDefinition=_graph(_FIRST_STEP),
        RoleArn=role_arn,
        ClientRequestToken=_token(),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_pipeline(sm, pipeline))

    first_versions = _versions(sm, pipeline)
    assert len(first_versions) == 1, (
        f"a new pipeline must have exactly one version, ListPipelineVersions gave "
        f"{sorted(first_versions)!r}"
    )
    (first_id,) = first_versions
    assert isinstance(first_id, int) and not isinstance(first_id, bool) and first_id >= 1, (
        f"a pipeline version id is a positive integer, ListPipelineVersions gave {first_id!r}"
    )

    second_id = sm.update_pipeline(PipelineName=pipeline, PipelineDefinition=_graph(_SECOND_STEP))[
        "PipelineVersionId"
    ]
    both = _versions(sm, pipeline)
    assert set(both) == {first_id, second_id} and second_id == first_id + 1, (
        f"UpdatePipeline must add the next version {first_id + 1!r} beside version {first_id!r}; "
        f"it returned {second_id!r} and the listing holds {sorted(both)!r}"
    )

    pinned_arn = sm.start_pipeline_execution(
        PipelineName=pipeline, PipelineVersionId=first_id, ClientRequestToken=_token()
    )["PipelineExecutionArn"]
    latest_arn = sm.start_pipeline_execution(
        PipelineName=pipeline, ClientRequestToken=_token()
    )["PipelineExecutionArn"]
    _assert_execution_arn(ctx, pipeline, pinned_arn)
    _assert_execution_arn(ctx, pipeline, latest_arn)
    assert pinned_arn != latest_arn, "two StartPipelineExecution calls must mint two distinct ARNs"
    pinned = _finish(ctx, sm, pinned_arn)
    latest = _finish(ctx, sm, latest_arn)

    for label, seen in (("pinned", pinned), ("unpinned", latest)):
        assert seen["PipelineExecutionStatus"] == "Succeeded", (
            f"the {label} execution of an always-true Condition step must succeed, got "
            f"{seen['PipelineExecutionStatus']!r} (FailureReason={seen.get('FailureReason')!r})"
        )
    assert pinned["PipelineVersionId"] == first_id, (
        f"the execution started with PipelineVersionId={first_id!r} reports version "
        f"{pinned.get('PipelineVersionId')!r}"
    )
    assert latest["PipelineVersionId"] == second_id, (
        f"an execution started without a version must run the latest {second_id!r}, it reports "
        f"{latest.get('PipelineVersionId')!r}"
    )

    assert _ran(sm, pinned_arn) == {_FIRST_STEP}, (
        f"the pinned execution must run only the first version's step {_FIRST_STEP!r}, it ran "
        f"{sorted(_ran(sm, pinned_arn))!r}"
    )
    assert _ran(sm, latest_arn) == {_SECOND_STEP}, (
        f"the unpinned execution must run only the latest version's step {_SECOND_STEP!r}, it ran "
        f"{sorted(_ran(sm, latest_arn))!r}"
    )

    for arn, step in ((pinned_arn, _FIRST_STEP), (latest_arn, _SECOND_STEP)):
        body = sm.describe_pipeline_definition_for_execution(PipelineExecutionArn=arn)[
            "PipelineDefinition"
        ]
        declared = [s["Name"] for s in json.loads(body)["Steps"]]
        assert declared == [step], (
            f"the definition an execution ran must be its own version's, with steps [{step!r}]; "
            f"DescribePipelineDefinitionForExecution gave {declared!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
