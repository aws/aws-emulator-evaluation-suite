"""retry-after-callback-step-failure-reruns-step-to-success."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retry-after-callback-step-failure-reruns-step-to-success"
GROUP = "pipeline-execution"
SERVICES = ["sagemaker"]

_GATE = "ReviewGate"
_DONE = ("Succeeded", "Failed", "Stopped")
_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:pipeline/[^/]+/execution/[a-z0-9]+$")


def _seconds(ctx, want: float, keep: float = 30.0) -> float:
    """``want`` seconds, cut to what the check has left less ``keep``, never below 10 s."""
    left = ctx.time_left()
    if left is None:
        return want
    return max(10.0, min(want, left - keep))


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


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _queue_and_role(ctx) -> tuple[str, str]:
    """A queue the Callback step posts to, and a role SageMaker assumes that may send only there."""
    sqs, iam = ctx.client("sqs"), ctx.client("iam")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-smretry-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    name = ctx.unique_name("sim2real-behav-smretry-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="send-to-callback-queue",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                            "Effect": "Allow", "Action": "sqs:SendMessage",
                            "Resource": queue_arn}]}))
    return url, arn


def _steps(sm, execution_arn: str) -> list:
    return sm.list_pipeline_execution_steps(
        PipelineExecutionArn=execution_arn)["PipelineExecutionSteps"]


def _status(sm, execution_arn: str) -> str:
    return sm.describe_pipeline_execution(
        PipelineExecutionArn=execution_arn)["PipelineExecutionStatus"]


def _await_token(ctx, sm, execution_arn: str, spent: set):
    """The callback token of the gate's running attempt that is not in ``spent``; None when the
    execution ended first because IAM had not yet let SageMaker use the new role."""
    deadline = time.monotonic() + _seconds(ctx, 240)
    while True:
        for row in _steps(sm, execution_arn):
            token = row.get("Metadata", {}).get("Callback", {}).get("CallbackToken")
            if row["StepStatus"] == "Executing" and token and token not in spent:
                return token
        status = _status(sm, execution_arn)
        if status in _DONE:
            rows = _steps(sm, execution_arn)
            if not spent and any("assume" in (r.get("FailureReason") or "").lower()
                                 or "trust" in (r.get("FailureReason") or "").lower()
                                 for r in rows):
                return None
            raise AssertionError(f"execution ended {status!r} before its gate waited: {rows!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the gate never issued a callback token: {_steps(sm, execution_arn)!r}")
        time.sleep(2)


def _await_done(ctx, sm, execution_arn: str) -> str:
    deadline = time.monotonic() + _seconds(ctx, 240)
    while True:
        status = _status(sm, execution_arn)
        if status in _DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {status!r} when the wait ran out")
        time.sleep(2)


def _wind_down(ctx, sm, execution_arn: str, open_tokens: list) -> None:
    """Fail any gate still waiting so the execution ends before its pipeline is deleted."""
    if _status(sm, execution_arn) in _DONE:
        return
    for token in open_tokens:
        try:
            sm.send_pipeline_execution_step_failure(CallbackToken=token, FailureReason="teardown")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
    _await_done(ctx, sm, execution_arn)


def _launch(ctx, sm, queue_url: str, role_arn: str) -> tuple[str, str, list, str]:
    """A fresh pipeline whose execution's gate is waiting: (pipeline, execution ARN, open tokens,
    token)."""
    definition = {
        "Version": "2020-12-01",
        "Steps": [{"Name": _GATE, "Type": "Callback", "SqsQueueUrl": queue_url,
                   "Arguments": {"stage": "review"},
                   "OutputParameters": [{"OutputName": "verdict", "OutputType": "String"}]}],
    }
    for attempt in range(4):
        name = ctx.unique_name("sim2real-behav-smretry-")
        sm.create_pipeline(PipelineName=name, PipelineDefinition=json.dumps(definition),
                           RoleArn=role_arn, ClientRequestToken=str(uuid.uuid4()),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(_teardown(lambda n=name: sm.delete_pipeline(
            PipelineName=n, ClientRequestToken=str(uuid.uuid4())), "ResourceNotFound"))
        execution_arn = sm.start_pipeline_execution(
            PipelineName=name, ClientRequestToken=str(uuid.uuid4()))["PipelineExecutionArn"]
        open_tokens: list = []
        ctx.on_cleanup(lambda a=execution_arn, t=open_tokens: _wind_down(ctx, sm, a, t))
        token = _await_token(ctx, sm, execution_arn, set())
        if token is not None:
            open_tokens.append(token)
            return name, execution_arn, open_tokens, token
        # IAM propagation exposes no condition to poll; a fresh execution is the retry.
        time.sleep(10 * (attempt + 1))
    raise AssertionError(f"SageMaker never assumed the new role {role_arn!r}")


def _gate_rows(sm, execution_arn: str) -> list:
    return [(r["StepName"], r["StepStatus"], r.get("FailureReason"),
             r["Metadata"]["Callback"]["CallbackToken"]) for r in _steps(sm, execution_arn)]


def _executions(sm, pipeline: str) -> list:
    rows, token = [], None
    while True:
        page = sm.list_pipeline_executions(
            PipelineName=pipeline, **({"NextToken": token} if token else {}))
        rows += [(e["PipelineExecutionArn"], e["PipelineExecutionStatus"])
                 for e in page["PipelineExecutionSummaries"]]
        token = page.get("NextToken")
        if not token:
            return rows


def _listed(ctx, sm, pipeline: str, want: list) -> list:
    """The pipeline's executions, read until they equal ``want`` or the wait runs out."""
    deadline = time.monotonic() + _seconds(ctx, 60)
    while True:
        rows = _executions(sm, pipeline)
        if rows == want or time.monotonic() > deadline:
            return rows
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Callback step failed through its token fails the execution; retrying that execution
    reruns the step under a fresh token, and answering it with success ends the same run Succeeded.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_RetryPipelineExecution.html
    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/build-and-manage-steps-types.html
    """
    sm = ctx.client("sagemaker")
    queue_url, role_arn = _queue_and_role(ctx)
    pipeline, execution_arn, open_tokens, first = _launch(ctx, sm, queue_url, role_arn)
    assert _ARN.match(execution_arn), f"execution ARN has an unexpected form: {execution_arn!r}"
    assert re.fullmatch(r"[A-Za-z0-9]{10}", first), f"callback token form: {first!r}"

    failed = sm.send_pipeline_execution_step_failure(
        CallbackToken=first, FailureReason="reviewer declined",
        ClientRequestToken=str(uuid.uuid4()))
    assert failed["PipelineExecutionArn"] == execution_arn, (
        f"the failure answer named another execution: {failed['PipelineExecutionArn']!r}")
    open_tokens.remove(first)
    status = _await_done(ctx, sm, execution_arn)
    assert status == "Failed", f"a failed gate left the execution {status!r}"
    rows = _gate_rows(sm, execution_arn)
    assert rows == [(_GATE, "Failed", "reviewer declined", first)], (
        f"the failed gate reads back as {rows!r}")

    retried = sm.retry_pipeline_execution(
        PipelineExecutionArn=execution_arn, ClientRequestToken=str(uuid.uuid4()))
    assert retried["PipelineExecutionArn"] == execution_arn, (
        f"the retry answered another execution: {retried['PipelineExecutionArn']!r}")
    second = _await_token(ctx, sm, execution_arn, {first})
    open_tokens.append(second)
    assert re.fullmatch(r"[A-Za-z0-9]{10}", second), f"retried callback token form: {second!r}"
    rows = _gate_rows(sm, execution_arn)
    assert rows == [(_GATE, "Executing", None, second)], (
        f"the retried gate reads back as {rows!r}")
    listed = _listed(ctx, sm, pipeline, [(execution_arn, "Executing")])
    assert listed == [(execution_arn, "Executing")], (
        f"the retry should run the same execution again, the pipeline lists {listed!r}")

    answered = sm.send_pipeline_execution_step_success(
        CallbackToken=second, OutputParameters=[{"Name": "verdict", "Value": "approved"}],
        ClientRequestToken=str(uuid.uuid4()))
    assert answered["PipelineExecutionArn"] == execution_arn, (
        f"the success answer named another execution: {answered['PipelineExecutionArn']!r}")
    open_tokens.remove(second)
    status = _await_done(ctx, sm, execution_arn)
    assert status == "Succeeded", f"the answered retry ended {status!r}"
    final = _steps(sm, execution_arn)
    assert [(r["StepName"], r["StepStatus"]) for r in final] == [(_GATE, "Succeeded")], (
        f"the gate after the retry reads {final!r}")
    outputs = final[0]["Metadata"]["Callback"].get("OutputParameters")
    assert outputs == [{"Name": "verdict", "Value": "approved"}], (
        f"the gate's outputs read back as {outputs!r}")
    listed = _listed(ctx, sm, pipeline, [(execution_arn, "Succeeded")])
    assert listed == [(execution_arn, "Succeeded")], f"the pipeline lists {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
