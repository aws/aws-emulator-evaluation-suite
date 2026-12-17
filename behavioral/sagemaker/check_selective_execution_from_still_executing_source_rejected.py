"""selective-execution-from-still-executing-source-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "selective-execution-from-still-executing-source-rejected"
GROUP = "pipeline-selective-execution"
SERVICES = ["sagemaker"]

_FIRST = "Collect"
_SECOND = "Publish"
_ENDED = ("Succeeded", "Failed", "Stopped")


def _quiet_if_gone(undo, *gone_codes: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _within(ctx, want: float) -> float:
    """``want`` seconds, held under what the check has left, keeping 40 s for teardown."""
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - 40.0))


def _remove_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _two_step_pipeline(ctx, sm) -> str:
    """A pipeline of two Callback steps, Publish after Collect, posting to the check's own queue."""
    sqs, iam = ctx.client("sqs"), ctx.client("iam")
    queue = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-smsx-"),
                             tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_quiet_if_gone(lambda: sqs.delete_queue(QueueUrl=queue),
                                  "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role = ctx.unique_name("sim2real-behav-smsx-")
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_gone(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="post-callback-messages",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                            "Effect": "Allow", "Action": "sqs:SendMessage",
                            "Resource": queue_arn}]}))
    out = [{"OutputName": "result", "OutputType": "String"}]
    definition = {"Version": "2020-12-01", "Steps": [
        {"Name": _FIRST, "Type": "Callback", "SqsQueueUrl": queue,
         "Arguments": {"phase": "collect"}, "OutputParameters": out},
        {"Name": _SECOND, "Type": "Callback", "SqsQueueUrl": queue, "DependsOn": [_FIRST],
         "Arguments": {"phase": "publish"}, "OutputParameters": out},
    ]}
    pipeline = ctx.unique_name("sim2real-behav-smsx-")
    sm.create_pipeline(PipelineName=pipeline, PipelineDefinition=json.dumps(definition),
                       RoleArn=role_arn, ClientRequestToken=str(uuid.uuid4()),
                       Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_quiet_if_gone(lambda: sm.delete_pipeline(
        PipelineName=pipeline, ClientRequestToken=str(uuid.uuid4())), "ResourceNotFound"))
    return pipeline


def _steps(sm, run: str) -> dict:
    rows = sm.list_pipeline_execution_steps(PipelineExecutionArn=run)["PipelineExecutionSteps"]
    return {row["StepName"]: row for row in rows}


def _status(sm, run: str) -> str:
    return sm.describe_pipeline_execution(PipelineExecutionArn=run)["PipelineExecutionStatus"]


def _settle(ctx, sm, run: str) -> str:
    """Poll the run until it reaches a terminal status, and return that status."""
    deadline = time.monotonic() + _within(ctx, 240.0)
    while True:
        status = _status(sm, run)
        if status in _ENDED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"run still {status!r} when its wait ran out")
        time.sleep(2)


def _close_out(ctx, sm, run: str) -> None:
    """Fail every callback still waiting in ``run``, then wait for it to end."""
    if _status(sm, run) in _ENDED:
        return
    for row in _steps(sm, run).values():
        token = row.get("Metadata", {}).get("Callback", {}).get("CallbackToken")
        if row["StepStatus"] == "Executing" and token:
            sm.send_pipeline_execution_step_failure(CallbackToken=token,
                                                    FailureReason="closed at teardown")
    _settle(ctx, sm, run)


def _start(ctx, sm, pipeline: str, **extra) -> str:
    run = sm.start_pipeline_execution(PipelineName=pipeline, ClientRequestToken=str(uuid.uuid4()),
                                      **extra)["PipelineExecutionArn"]
    ctx.on_cleanup(lambda r=run: _close_out(ctx, sm, r))
    return run


def _waiting_token(ctx, sm, run: str, step: str):
    """The callback token ``step`` waits on in ``run``; None when the run ended first."""
    deadline = time.monotonic() + _within(ctx, 180.0)
    while True:
        row = _steps(sm, run).get(step)
        if row and row["StepStatus"] == "Executing":
            token = row.get("Metadata", {}).get("Callback", {}).get("CallbackToken")
            if token:
                return token
        if _status(sm, run) in _ENDED:
            return None
        if time.monotonic() > deadline:
            raise AssertionError(f"{step} never waited on a callback: {_steps(sm, run)!r}")
        time.sleep(2)


def _first_waiting(ctx, sm, pipeline: str, step: str, **extra) -> tuple[str, str]:
    """Start runs until one reaches ``step``'s callback: SageMaker may need a few seconds before
    it can assume a just-created role, and IAM offers no condition to poll for that."""
    for attempt in range(4):
        run = _start(ctx, sm, pipeline, **extra)
        token = _waiting_token(ctx, sm, run, step)
        if token is not None:
            return run, token
        # poll-interval: IAM propagation backoff between fresh runs, bounded at four attempts
        time.sleep(8 * (attempt + 1))
    raise AssertionError(f"no run of {pipeline!r} reached {step} with the new role")


def _answer(sm, token: str, value: str) -> None:
    sm.send_pipeline_execution_step_success(
        CallbackToken=token, OutputParameters=[{"Name": "result", "Value": value}],
        ClientRequestToken=str(uuid.uuid4()))


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _runs(sm, pipeline: str) -> set:
    arns = set()
    for page in sm.get_paginator("list_pipeline_executions").paginate(PipelineName=pipeline):
        arns.update(s["PipelineExecutionArn"] for s in page["PipelineExecutionSummaries"])
    return arns



def _listed(ctx, sm, pipeline: str, want: set) -> set:
    """Poll the pipeline's run list until it holds every run in ``want``; return the whole list."""
    deadline = time.monotonic() + _within(ctx, 60.0)
    while True:
        seen = _runs(sm, pipeline)
        if want <= seen:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"the run list {sorted(seen)!r} never showed {sorted(want)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartPipelineExecution refuses a selective run whose source run is still executing and starts
    nothing; the identical request is accepted once that source run has succeeded.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_SelectiveExecutionConfig.html
    """
    sm = ctx.client("sagemaker")
    pipeline = _two_step_pipeline(ctx, sm)
    source, token = _first_waiting(ctx, sm, pipeline, _FIRST)
    known = _listed(ctx, sm, pipeline, {source})
    config = {"SourcePipelineExecutionArn": source, "SelectedSteps": [{"StepName": _SECOND}]}
    request = {"PipelineName": pipeline, "ClientRequestToken": str(uuid.uuid4()),
               "SelectiveExecutionConfig": config}

    code, message = _refusal(lambda: sm.start_pipeline_execution(**request))
    assert code == "ValidationException", (
        f"a selective run from an executing source was refused with {code!r}: {message!r}")
    assert message.startswith(f"Source pipeline execution '{source}' with status ") and (
        message.endswith(" is not in a valid state for selective execution.")), (
        f"the refusal does not name the source run as not in a valid state: {message!r}")
    assert _runs(sm, pipeline) == known, "the refused selective request started a run"
    waiting = _steps(sm, source)
    assert (waiting[_FIRST]["StepStatus"], sorted(waiting)) == ("Executing", [_FIRST]), (
        f"the refused request moved the source run: {waiting!r}")

    _answer(sm, token, "collected")
    token = _waiting_token(ctx, sm, source, _SECOND)
    assert token is not None, f"the source run ended before {_SECOND} waited: {_steps(sm, source)!r}"
    _answer(sm, token, "published")
    status = _settle(ctx, sm, source)
    assert status == "Succeeded", f"the source run ended {status!r}"

    accepted = sm.start_pipeline_execution(**request)["PipelineExecutionArn"]
    ctx.on_cleanup(lambda: _close_out(ctx, sm, accepted))
    assert accepted not in known, "the accepted selective request answered an earlier run"
    token = _waiting_token(ctx, sm, accepted, _SECOND)
    assert token is not None, f"the accepted run ended before {_SECOND} waited: {_steps(sm, accepted)!r}"
    _answer(sm, token, "published-again")
    status = _settle(ctx, sm, accepted)
    assert status == "Succeeded", f"the accepted selective run ended {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
