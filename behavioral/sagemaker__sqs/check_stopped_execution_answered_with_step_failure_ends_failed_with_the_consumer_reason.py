"""stopped-execution-answered-with-step-failure-ends-failed-with-the-consumer-reason."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stopped-execution-answered-with-step-failure-ends-failed-with-the-consumer-reason"
GROUP = "callback"
SERVICES = ["sagemaker", "sqs"]

_STEP = "ExternalExport"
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
    role = ctx.unique_name("sim2real-xsvc-cbfail-")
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
        RoleName=role, PolicyName="queue-send-only",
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
    """Run a fresh pipeline until its execution delivers the first callback message."""
    for attempt in range(4):
        pipeline = ctx.unique_name("sim2real-xsvc-cbfail-")
        _create_pipeline(sm, pipeline, definition, role_arn)
        ctx.on_cleanup(_teardown(lambda p=pipeline: sm.delete_pipeline(PipelineName=p),
                                 "ResourceNotFound"))
        execution_arn = sm.start_pipeline_execution(
            PipelineName=pipeline, PipelineParameters=parameters,
        )["PipelineExecutionArn"]
        token_box: list = []
        ctx.on_cleanup(lambda a=execution_arn, b=token_box: _settle(ctx, sm, a, b))
        body = _next_body(ctx, sqs, sm, queue_url, execution_arn, 240)
        if body is not None:
            return execution_arn, token_box, body
        # IAM propagation exposes no condition to poll; the fresh execution above is the retry.
        time.sleep(10 * (attempt + 1))
    raise AssertionError(f"SageMaker never assumed the new role {role_arn!r}")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A consumer that answers the Stopping message of a stopped execution with a step failure
    ends the execution Failed, and the step reports the reason the consumer gave.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/build-and-manage-steps-types.html
    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_SendPipelineExecutionStepFailure.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    sm = ctx.client("sagemaker")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-cbfail-"), tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role_arn = _pipeline_role(ctx, iam, queue_arn)

    definition = {
        "Version": "2020-12-01",
        "Parameters": [{"Name": "Export", "Type": "String", "DefaultValue": "none"}],
        "Steps": [{
            "Name": _STEP, "Type": "Callback", "SqsQueueUrl": queue_url,
            "Arguments": {"export": {"Get": "Parameters.Export"}},
        }],
    }
    export = ctx.unique_name("export-")
    execution_arn, token_box, first = _start_until_assumable(
        ctx, sm, sqs, queue_url, definition, role_arn, [{"Name": "Export", "Value": export}])
    token = first.get("token")
    assert isinstance(token, str) and len(token) == 10 and token.isalnum(), (
        f"the callback message carries no 10-character token: {first!r}")
    token_box.append(token)

    sm.stop_pipeline_execution(PipelineExecutionArn=execution_arn)
    stopping = _next_body(ctx, sqs, sm, queue_url, execution_arn, 120)
    assert stopping is not None, "the stopped execution ended without a Stopping message"
    assert (stopping.get("status"), stopping.get("token")) == ("Stopping", token), (
        f"the stop did not queue a Stopping message for the same token: {stopping!r}")
    assert stopping.get("arguments") == {"export": export}, (
        f"the Stopping message lost the step arguments: {stopping.get('arguments')!r}")

    reason = f"export {export} cancelled by its consumer"
    answered = sm.send_pipeline_execution_step_failure(CallbackToken=token, FailureReason=reason)
    token_box.clear()
    assert answered["PipelineExecutionArn"] == execution_arn, (
        f"the failure answer resolved another execution: {answered['PipelineExecutionArn']!r}")
    final = _wait_terminal(ctx, sm, execution_arn, 240)
    assert final["PipelineExecutionStatus"] == "Failed", (
        f"a stopped execution answered with a step failure must end Failed, not "
        f"{final['PipelineExecutionStatus']!r}")
    rows = sm.list_pipeline_execution_steps(
        PipelineExecutionArn=execution_arn)["PipelineExecutionSteps"]
    got = [(r["StepName"], r["StepStatus"], r.get("FailureReason")) for r in rows]
    assert got == [(_STEP, "Failed", reason)], f"the callback step ended {got!r}"
    assert rows[0]["Metadata"]["Callback"].get("CallbackToken") == token, (
        f"the step metadata names another token: {rows[0]['Metadata']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
