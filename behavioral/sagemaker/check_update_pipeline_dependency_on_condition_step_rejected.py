"""update-pipeline-dependency-on-condition-step-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipeline-dependency-on-condition-step-rejected"
GROUP = "validation"
SERVICES = ["sagemaker"]

_GATE = "Gate"
_FOLLOWER = "Follower"
_TERMINAL = ("Succeeded", "Failed", "Stopped", "CompletedWithFailures")


def _budget(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the check's remaining time less ``reserve_s``
    but never under 5 s; ``cap_s`` when the check runs without a budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - reserve_s))


def _always(name: str, **extra) -> dict:
    step = {
        "Name": name,
        "Type": "Condition",
        "Arguments": {
            "Conditions": [{"Type": "Equals", "LeftValue": "on", "RightValue": "on"}],
            "IfSteps": [],
            "ElseSteps": [],
        },
    }
    step.update(extra)
    return step


def _definition(*steps: dict) -> str:
    return json.dumps({"Version": "2020-12-01", "Parameters": [], "Steps": list(steps)})


def _refusal(call) -> tuple:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _quiet_if_gone(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _remove_pipeline(sm, name: str) -> None:
    """DeletePipeline, then poll DescribePipeline to not-found before the role goes."""
    try:
        sm.delete_pipeline(PipelineName=name, ClientRequestToken=uuid.uuid4().hex)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise
    stop_at = time.monotonic() + 90
    while True:
        try:
            sm.describe_pipeline(PipelineName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFound":
                return
            raise
        if time.monotonic() > stop_at:
            raise AssertionError(f"pipeline {name!r} still exists 90 s after its delete")
        time.sleep(2)


def _execute(ctx, sm, pipeline: str) -> tuple:
    """Run the current version to a terminal status; return (status, step names run)."""
    arn = sm.start_pipeline_execution(
        PipelineName=pipeline, ClientRequestToken=uuid.uuid4().hex
    )["PipelineExecutionArn"]
    shape = (
        rf"arn:aws:sagemaker:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
        rf"pipeline/{re.escape(pipeline)}/execution/[a-z0-9]+"
    )
    assert re.fullmatch(shape, arn), (
        f"StartPipelineExecution must return an ARN under pipeline {pipeline!r}; got one of length "
        f"{len(arn)} not shaped arn:aws:sagemaker:<region>:<account>:pipeline/<name>/execution/<id>"
    )
    stop_at = time.monotonic() + _budget(ctx, 300.0, 90)
    while True:
        status = sm.describe_pipeline_execution(PipelineExecutionArn=arn)["PipelineExecutionStatus"]
        if status in _TERMINAL:
            break
        if time.monotonic() > stop_at:
            raise AssertionError(f"execution of {pipeline!r} still {status!r} at its deadline")
        time.sleep(2)
    ran = set()
    for page in sm.get_paginator("list_pipeline_execution_steps").paginate(PipelineExecutionArn=arn):
        ran.update(step["StepName"] for step in page["PipelineExecutionSteps"])
    return status, ran


def _version_ids(sm, pipeline: str) -> set:
    ids = set()
    for page in sm.get_paginator("list_pipeline_versions").paginate(PipelineName=pipeline):
        ids.update(v["PipelineVersionId"] for v in page["PipelineVersionSummaries"])
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdatePipeline refuses a step depending on a Condition step, by run condition or by step name,
    adds no version and leaves the prior graph running; the steps without it are accepted."""
    sm = ctx.client("sagemaker")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-behav-smupd-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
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
    ctx.on_cleanup(_quiet_if_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    pipeline = ctx.unique_name("sim2real-behav-smupd-")[:80]
    sm.create_pipeline(
        PipelineName=pipeline,
        PipelineDefinition=_definition(_always(_GATE)),
        RoleArn=role_arn,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_pipeline(sm, pipeline))
    before = _version_ids(sm, pipeline)
    assert len(before) == 1, f"a new pipeline must list one version, got {sorted(before)!r}"
    assert all(isinstance(v, int) and not isinstance(v, bool) and v >= 1 for v in before), (
        f"a pipeline version id is a positive integer, ListPipelineVersions gave {sorted(before)!r}"
    )

    for form, dependency in (("run-condition", {"Step": _GATE, "Trigger": "Any"}), ("name", _GATE)):
        got = _refusal(lambda dep=dependency: sm.update_pipeline(
            PipelineName=pipeline,
            PipelineDefinition=_definition(_always(_GATE), _always(_FOLLOWER, DependsOn=[dep])),
        ))
        assert got == (
            "ValidationException", f"Step: {_FOLLOWER} can not depends on ConditionStep: {_GATE}"
        ), f"an update whose step depends on a Condition step by {form} was refused with {got!r}"

    after = _version_ids(sm, pipeline)
    assert after == before, f"a refused update must add no version: {sorted(before)!r} -> {sorted(after)!r}"
    stored = [s["Name"] for s in json.loads(
        sm.describe_pipeline(PipelineName=pipeline)["PipelineDefinition"])["Steps"]]
    assert stored == [_GATE], f"a refused update must leave the stored steps [{_GATE!r}], got {stored!r}"
    status, ran = _execute(ctx, sm, pipeline)
    assert (status, ran) == ("Succeeded", {_GATE}), (
        f"after the refused update an execution must run only {_GATE!r} and succeed, got "
        f"status {status!r} with steps {sorted(ran)!r}"
    )

    accepted = sm.update_pipeline(
        PipelineName=pipeline, PipelineDefinition=_definition(_always(_GATE), _always(_FOLLOWER))
    )["PipelineVersionId"]
    assert accepted == max(before) + 1 and _version_ids(sm, pipeline) == before | {accepted}, (
        f"the same steps without the dependency must be accepted as version "
        f"{max(before) + 1!r} beside {sorted(before)!r}; UpdatePipeline returned {accepted!r}"
    )
    status, ran = _execute(ctx, sm, pipeline)
    assert (status, ran) == ("Succeeded", {_GATE, _FOLLOWER}), (
        f"the accepted update must run both {_GATE!r} and {_FOLLOWER!r}, got status {status!r} "
        f"with steps {sorted(ran)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
