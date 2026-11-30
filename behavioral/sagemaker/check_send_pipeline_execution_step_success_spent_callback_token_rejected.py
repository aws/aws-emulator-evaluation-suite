"""send-pipeline-execution-step-success-spent-callback-token-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-pipeline-execution-step-success-spent-callback-token-rejected"
GROUP = "pipelines-callback"
SERVICES = ["sagemaker"]

_STEP = "AwaitApproval"
_OUTPUT = "Verdict"
_TERMINAL = ("Succeeded", "Failed", "Stopped")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _gone(undo, *codes: str):
    """A cleanup running ``undo()``; only the resource's own not-found ``codes`` are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _make_role(ctx, queue_arn: str) -> str:
    """A role SageMaker assumes, allowed only to post to the check's queue."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-cbs-role-")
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
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="post-token", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="post-token"), "NoSuchEntity"
    ))
    # fixed-wait: IAM exposes no condition saying the new policy is effective for SageMaker.
    time.sleep(10)
    return arn


def _create_pipeline(ctx, sm, role_arn: str, queue_url: str) -> str:
    name = ctx.unique_name("sim2real-cbs-pl-")
    definition = json.dumps({
        "Version": "2020-12-01",
        "Parameters": [],
        "Steps": [{
            "Name": _STEP,
            "Type": "Callback",
            "Arguments": {"ticket": "review"},
            "SqsQueueUrl": queue_url,
            "OutputParameters": [{"OutputName": _OUTPUT, "OutputType": "String"}],
        }],
    })
    for attempt in range(8):
        try:
            sm.create_pipeline(
                PipelineName=name, PipelineDefinition=definition, RoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # A role IAM has not yet propagated to SageMaker is refused as not assumable.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_gone(lambda: sm.delete_pipeline(PipelineName=name), "ResourceNotFound"))
    return name


def _receive_token(sqs, queue_url: str, execution_arn: str, budget_s: float) -> dict:
    """The callback message for ``execution_arn``, polled from the check's queue."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=queue_url, WaitTimeSeconds=10, MaxNumberOfMessages=1)
        for msg in got.get("Messages", []):
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
            body = json.loads(msg["Body"])
            if body.get("pipelineExecutionArn") == execution_arn:
                return body
    raise AssertionError(f"no callback message for the execution reached the queue in {budget_s}s")


def _wait_status(sm, arn: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = sm.describe_pipeline_execution(PipelineExecutionArn=arn)["PipelineExecutionStatus"]
        if status in _TERMINAL:
            return status
        time.sleep(2)
    raise AssertionError(f"execution not terminal after {budget_s}s; last status {status!r}")


def _callback_step(sm, arn: str) -> dict:
    steps = sm.list_pipeline_execution_steps(PipelineExecutionArn=arn)["PipelineExecutionSteps"]
    mine = [s for s in steps if s["StepName"] == _STEP]
    assert len(mine) == 1, f"expected one {_STEP!r} step, got {[s['StepName'] for s in steps]!r}"
    return mine[0]


def _settle(sm, arn: str, token_box: dict) -> None:
    """Release a callback step still waiting, so the execution ends before its pipeline goes."""
    status = sm.describe_pipeline_execution(PipelineExecutionArn=arn)["PipelineExecutionStatus"]
    if status in _TERMINAL:
        return
    token = token_box.get("token") or _callback_step(sm, arn)["Metadata"]["Callback"]["CallbackToken"]
    sm.send_pipeline_execution_step_failure(CallbackToken=token, FailureReason="released")
    _wait_status(sm, arn, 120)


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Callback step's token completes the step once: the first success resumes the run and
    records the output; a second SendPipelineExecutionStepSuccess with it is refused, unchanged.
    """
    sm = ctx.client("sagemaker")
    sqs = ctx.client("sqs")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-cbs-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_gone(
        lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
    ))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    role_arn = _make_role(ctx, queue_arn)
    pipeline = _create_pipeline(ctx, sm, role_arn, queue_url)

    execution_arn = sm.start_pipeline_execution(PipelineName=pipeline)["PipelineExecutionArn"]
    arn_form = rf"arn:aws:sagemaker:{ctx.region}:{ctx.account}:pipeline/{pipeline}/execution/[a-z0-9]+"
    assert re.fullmatch(arn_form, execution_arn), (
        f"the execution ARN has an unexpected form ({len(execution_arn)} chars)"
    )
    token_box: dict = {}
    ctx.on_cleanup(lambda: _settle(sm, execution_arn, token_box))

    message = _receive_token(sqs, queue_url, execution_arn, 240)
    token = message["token"]
    assert isinstance(token, str) and token, "the callback message must carry a non-empty token"
    token_box["token"] = token
    assert message["arguments"] == {"ticket": "review"}, (
        f"the callback message must carry the step's declared arguments, got {message['arguments']!r}"
    )
    listed = _callback_step(sm, execution_arn)["Metadata"]["Callback"]["CallbackToken"]
    assert listed == token, "the token in the queue message differs from the step's CallbackToken"

    first = sm.send_pipeline_execution_step_success(
        CallbackToken=token, OutputParameters=[{"Name": _OUTPUT, "Value": "approved"}]
    )
    assert first["PipelineExecutionArn"] == execution_arn, (
        f"the success names execution {first['PipelineExecutionArn']!r}, not the one started"
    )
    status = _wait_status(sm, execution_arn, 180)
    assert status == "Succeeded", f"a released callback must let the run succeed, got {status!r}"
    step = _callback_step(sm, execution_arn)
    outputs = step["Metadata"]["Callback"].get("OutputParameters")
    assert outputs == [{"Name": _OUTPUT, "Value": "approved"}], (
        f"the step must record the output sent with the success, got {outputs!r}"
    )

    code, msg = _refusal(lambda: sm.send_pipeline_execution_step_success(
        CallbackToken=token, OutputParameters=[{"Name": _OUTPUT, "Value": "rejected"}]
    ))
    assert code == "ValidationException", f"reusing a spent token: expected ValidationException, got {code!r}"
    assert msg.startswith(f"Step {_STEP} ") and msg.endswith(
        " cannot be succeeded as it is not in Executing or Stopping statuses."
    ), f"reusing a spent token: the refusal must say the step is not in Executing, got {msg!r}"

    after = _callback_step(sm, execution_arn)
    assert after["StepStatus"] == "Succeeded", f"step status moved to {after['StepStatus']!r}"
    assert after["Metadata"]["Callback"].get("OutputParameters") == outputs, (
        f"the refused call changed the step's outputs to "
        f"{after['Metadata']['Callback'].get('OutputParameters')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
