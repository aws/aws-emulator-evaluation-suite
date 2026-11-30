"""callback-token-answered-once-is-rejected-for-a-second-answer."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "callback-token-answered-once-is-rejected-for-a-second-answer"
GROUP = "callback"
SERVICES = ["sagemaker", "sqs"]

_STEP = "AwaitApproval"
_TERMINAL = ("Succeeded", "Failed", "Stopped")


def _budget(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the check's remaining time less ``reserve_s``
    but never under 5 s; ``cap_s`` when the check runs without a budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - reserve_s))


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _pipeline_role(ctx, iam, queue_arn: str) -> str:
    """A role SageMaker assumes, allowed only to send to the check's own queue."""
    role = ctx.unique_name("sim2real-xsvc-cbonce-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="callback-queue-send",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}),
    )
    return arn


def _create_pipeline(sm, name: str, definition: dict, role_arn: str) -> None:
    """CreatePipeline, retried while IAM has not yet made the new role visible to SageMaker."""
    for attempt in range(8):
        try:
            sm.create_pipeline(
                PipelineName=name, PipelineDefinition=json.dumps(definition), RoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower():
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"CreatePipeline kept refusing the new role {role_arn!r}")


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _describe(sm, execution_arn: str) -> dict:
    return sm.describe_pipeline_execution(PipelineExecutionArn=execution_arn)


def _wait_terminal(ctx, sm, execution_arn: str, budget_s: float) -> dict:
    deadline = time.monotonic() + _budget(ctx, budget_s, 20.0)
    while True:
        desc = _describe(sm, execution_arn)
        if desc["PipelineExecutionStatus"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution never reached a terminal status: {desc!r}")
        time.sleep(2)


def _settle(ctx, sm, execution_arn: str, token_box: list) -> None:
    """Stop the execution and answer its still unanswered callback, then wait until it is
    terminal. ``token_box`` holds the token only until the check answers it."""
    status = _describe(sm, execution_arn)["PipelineExecutionStatus"]
    if status in _TERMINAL:
        return
    if status == "Executing":
        sm.stop_pipeline_execution(PipelineExecutionArn=execution_arn)
    if token_box:
        sm.send_pipeline_execution_step_failure(
            CallbackToken=token_box[0], FailureReason="cleanup")
    _wait_terminal(ctx, sm, execution_arn, 240)


def _receive_body(sqs, queue_url: str):
    """One long-poll receive: the parsed body, deleted from the queue, or None."""
    msgs = sqs.receive_message(
        QueueUrl=queue_url, MaxNumberOfMessages=1, WaitTimeSeconds=5,
    ).get("Messages", [])
    if not msgs:
        return None
    sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msgs[0]["ReceiptHandle"])
    return json.loads(msgs[0]["Body"])


def _step_reasons(sm, execution_arn: str) -> list:
    steps = sm.list_pipeline_execution_steps(PipelineExecutionArn=execution_arn)
    return [(s["StepStatus"], s.get("FailureReason")) for s in steps["PipelineExecutionSteps"]]


def _next_body(ctx, sqs, sm, queue_url: str, execution_arn: str, budget_s: float):
    """The next callback message; None when the execution failed because IAM had not yet let
    SageMaker assume the new role, which a fresh execution outlives."""
    deadline = time.monotonic() + _budget(ctx, budget_s, 60.0)
    while time.monotonic() < deadline:
        body = _receive_body(sqs, queue_url)
        if body is not None:
            return body
        status = _describe(sm, execution_arn)["PipelineExecutionStatus"]
        if status in _TERMINAL:
            reasons = _step_reasons(sm, execution_arn)
            if any("does not trust" in (r or "") for _, r in reasons):
                return None
            raise AssertionError(f"execution ended {status!r} before any callback: {reasons!r}")
    raise AssertionError(
        f"no callback message reached the queue within {budget_s}s; execution "
        f"{_describe(sm, execution_arn)['PipelineExecutionStatus']!r}, steps "
        f"{_step_reasons(sm, execution_arn)!r}")


def _start_until_assumable(ctx, sm, sqs, queue_url: str, definition: dict, role_arn: str,
                           parameters: list):
    """Run a fresh pipeline until its execution delivers the first callback message; also return
    the seconds from the start to that delivery."""
    for attempt in range(4):
        pipeline = ctx.unique_name("sim2real-xsvc-cbonce-")
        _create_pipeline(sm, pipeline, definition, role_arn)
        ctx.on_cleanup(_teardown(lambda p=pipeline: sm.delete_pipeline(PipelineName=p),
                                 "ResourceNotFound"))
        started = time.monotonic()
        execution_arn = sm.start_pipeline_execution(
            PipelineName=pipeline, PipelineParameters=parameters,
        )["PipelineExecutionArn"]
        token_box: list = []
        ctx.on_cleanup(lambda a=execution_arn, b=token_box: _settle(ctx, sm, a, b))
        body = _next_body(ctx, sqs, sm, queue_url, execution_arn, 240)
        if body is not None:
            return execution_arn, token_box, body, time.monotonic() - started
        # IAM propagation exposes no condition to poll; the fresh execution above is the retry.
        time.sleep(10 * (attempt + 1))
    raise AssertionError(f"SageMaker never assumed the new role {role_arn!r}")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """The token a Callback step sends to its queue answers that step once: after a success answer
    ends the execution, a failure answer with the same token is refused and changes nothing.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/build-and-manage-steps-types.html
    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_SendPipelineExecutionStepFailure.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    sm = ctx.client("sagemaker")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-cbonce-"), tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role_arn = _pipeline_role(ctx, iam, queue_arn)

    definition = {
        "Version": "2020-12-01",
        "Parameters": [{"Name": "Ticket", "Type": "String", "DefaultValue": "none"}],
        "Steps": [{
            "Name": _STEP, "Type": "Callback", "SqsQueueUrl": queue_url,
            "Arguments": {"ticket": {"Get": "Parameters.Ticket"}},
            "OutputParameters": [{"OutputName": "approver", "OutputType": "String"}],
        }],
    }
    ticket = ctx.unique_name("ticket-")
    execution_arn, token_box, first, latency_s = _start_until_assumable(
        ctx, sm, sqs, queue_url, definition, role_arn, [{"Name": "Ticket", "Value": ticket}])
    token = first.get("token")
    assert isinstance(token, str) and len(token) == 10 and token.isalnum(), (
        f"the callback message carries no 10-character token: {first!r}")
    token_box.append(token)
    assert first.get("arguments") == {"ticket": ticket}, (
        f"the callback message did not carry the resolved step arguments: {first.get('arguments')!r}")

    # Positive control: the first answer with the queued token is accepted and ends the run.
    answered = sm.send_pipeline_execution_step_success(
        CallbackToken=token, OutputParameters=[{"Name": "approver", "Value": "first"}])
    token_box.clear()
    assert answered["PipelineExecutionArn"] == execution_arn, (
        f"the success answer resolved another execution: {answered['PipelineExecutionArn']!r}")
    final = _wait_terminal(ctx, sm, execution_arn, 240)
    assert final["PipelineExecutionStatus"] == "Succeeded", (
        f"the answered execution ended {final['PipelineExecutionStatus']!r}")

    got = _refusal(lambda: sm.send_pipeline_execution_step_failure(
        CallbackToken=token, FailureReason="late reviewer"))
    expected = (
        "ValidationException",
        f"Step {_STEP} cannot be failed as it is not in Executing or Stopping statuses.",
    )
    assert got == expected, f"a second answer with a used token gave {got!r}"

    after = _describe(sm, execution_arn)
    assert after["PipelineExecutionStatus"] == "Succeeded", (
        f"a refused answer moved the execution to {after['PipelineExecutionStatus']!r}")
    rows = sm.list_pipeline_execution_steps(
        PipelineExecutionArn=execution_arn)["PipelineExecutionSteps"]
    assert [(r["StepName"], r["StepStatus"]) for r in rows] == [(_STEP, "Succeeded")], (
        f"a refused answer changed the step: {[(r['StepName'], r['StepStatus']) for r in rows]!r}")
    outputs = {o["Name"]: o["Value"] for o in rows[0]["Metadata"]["Callback"]["OutputParameters"]}
    assert outputs == {"approver": "first"}, f"the step outputs changed to {outputs!r}"
    # Calibrated window: no callback is expected, so absence is held for three times the
    # measured delivery latency of the first callback on this same queue and role.
    hold_until = time.monotonic() + max(3 * latency_s, 15)
    while time.monotonic() < hold_until:
        queued = _receive_body(sqs, queue_url)
        assert queued is None, f"a refused answer queued another callback message: {queued!r}"
    counts = sqs.get_queue_attributes(
        QueueUrl=queue_url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert counts == {"ApproximateNumberOfMessages": "0",
                      "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"the queue holds messages after the refused answer: {counts!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
