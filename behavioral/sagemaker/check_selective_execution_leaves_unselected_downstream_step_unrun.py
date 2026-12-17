"""selective-execution-leaves-unselected-downstream-step-unrun."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "selective-execution-leaves-unselected-downstream-step-unrun"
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


def _output(row: dict) -> list:
    return row["Metadata"]["Callback"].get("OutputParameters", [])


def _full_run(ctx, sm, pipeline: str, first_value: str, second_value: str) -> str:
    """A whole run, both callbacks answered with the given values; it must end Succeeded."""
    run, token = _first_waiting(ctx, sm, pipeline, _FIRST)
    _answer(sm, token, first_value)
    token = _waiting_token(ctx, sm, run, _SECOND)
    assert token is not None, f"the run ended before {_SECOND} waited: {_steps(sm, run)!r}"
    _answer(sm, token, second_value)
    status = _settle(ctx, sm, run)
    assert status == "Succeeded", f"the whole run ended {status!r}: {_steps(sm, run)!r}"
    return run


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A selective run of the upstream step alone runs it and never starts the downstream step
    that depends on it, so the run ends Succeeded listing the selected step only.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/pipelines-selective-ex.html
    """
    sm = ctx.client("sagemaker")
    pipeline = _two_step_pipeline(ctx, sm)
    source = _full_run(ctx, sm, pipeline, "collected-once", "published-once")
    whole = _steps(sm, source)
    assert sorted(whole) == sorted([_FIRST, _SECOND]), f"the whole run lists {sorted(whole)!r}"

    config = {"SourcePipelineExecutionArn": source, "SelectedSteps": [{"StepName": _FIRST}]}
    upstream_only = _start(ctx, sm, pipeline, SelectiveExecutionConfig=config)
    token = _waiting_token(ctx, sm, upstream_only, _FIRST)
    assert token is not None, f"the selective run ended before {_FIRST} waited: {_steps(sm, upstream_only)!r}"
    fresh = f"collected-{uuid.uuid4().hex[:12]}"
    _answer(sm, token, fresh)
    status = _settle(ctx, sm, upstream_only)
    assert status == "Succeeded", f"the selective run ended {status!r}: {_steps(sm, upstream_only)!r}"

    rows = _steps(sm, upstream_only)
    assert sorted(rows) == [_FIRST], (
        f"the selective run lists steps {sorted(rows)!r}; the unselected downstream step must not run")
    assert (rows[_FIRST]["StepStatus"], _output(rows[_FIRST])) == (
        "Succeeded", [{"Name": "result", "Value": fresh}]), (
        f"the selected step reads {rows[_FIRST]['StepStatus']!r} with outputs {_output(rows[_FIRST])!r}")
    assert "SelectiveExecutionResult" not in rows[_FIRST], (
        f"the selected step claims a source: {rows[_FIRST].get('SelectiveExecutionResult')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
