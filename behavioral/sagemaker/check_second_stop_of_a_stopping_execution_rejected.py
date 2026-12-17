"""second-stop-of-a-stopping-execution-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-stop-of-a-stopping-execution-rejected"
GROUP = "pipelines"
SERVICES = ["sagemaker"]

_HOLD = "HoldForReviewer"
_FINISHED = ("Succeeded", "Failed", "Stopped")


def _wait_s(ctx, cap_s: float, keep_s: float) -> float:
    """``cap_s`` seconds, shortened so ``keep_s`` of the check's remaining time stays unused."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - keep_s))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; an accepted call raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _status(sm, arn: str) -> str:
    return sm.describe_pipeline_execution(PipelineExecutionArn=arn)["PipelineExecutionStatus"]


def _until(ctx, read, done, what: str, cap_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + _wait_s(ctx, cap_s, 60.0)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {cap_s}s; last read {value!r}")
        time.sleep(2)


def _hold_step(sm, arn: str) -> dict:
    """The callback step's entry in the execution's step list, or {} before it is listed."""
    steps = sm.list_pipeline_execution_steps(PipelineExecutionArn=arn)["PipelineExecutionSteps"]
    return next((s for s in steps if s["StepName"] == _HOLD), {})


def _finish(ctx, sm, arn: str, pending: list) -> None:
    """Bring the execution to an end: stop it, answer its outstanding callback, wait it out."""
    status = _status(sm, arn)
    if status in _FINISHED:
        return
    if status == "Executing":
        sm.stop_pipeline_execution(PipelineExecutionArn=arn, ClientRequestToken=uuid.uuid4().hex)
    if pending:
        sm.send_pipeline_execution_step_failure(CallbackToken=pending.pop(), FailureReason="teardown")
    _until(ctx, lambda: _status(sm, arn), lambda st: st in _FINISHED, "a finished execution", 240)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Stopping execution accepts a replayed stop token, refuses a new stop, and ends
    Succeeded when its callback is answered with success."""
    sm = ctx.client("sagemaker")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-stopping-"), tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-stopping-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="queue-send", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}))

    pipeline = ctx.unique_name("sim2real-stopping-")
    definition = json.dumps({
        "Version": "2020-12-01",
        "Steps": [{"Name": _HOLD, "Type": "Callback", "SqsQueueUrl": queue_url,
                   "Arguments": {"ticket": pipeline}, "OutputParameters": []}],
    })
    for attempt in range(8):
        try:
            sm.create_pipeline(PipelineName=pipeline, PipelineDefinition=definition,
                               RoleArn=role_arn, Tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            # A role IAM has just created can be refused until it propagates.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: sm.delete_pipeline(
        PipelineName=pipeline, ClientRequestToken=uuid.uuid4().hex), "ResourceNotFound"))

    execution = ""
    pending: list = []
    for attempt in range(4):
        execution = sm.start_pipeline_execution(
            PipelineName=pipeline, ClientRequestToken=uuid.uuid4().hex)["PipelineExecutionArn"]
        pending = []
        ctx.on_cleanup(lambda a=execution, p=pending: _finish(ctx, sm, a, p))
        step = _until(
            ctx, lambda a=execution: _hold_step(sm, a),
            lambda s: s.get("StepStatus") != "Starting" and s.get("StepStatus") is not None,
            "a callback step past Starting", 240)
        token = step.get("Metadata", {}).get("Callback", {}).get("CallbackToken")
        if step["StepStatus"] == "Executing" and token:
            pending.append(token)
            break
        # A role not yet assumable fails the step; retry with a new execution.
        _until(ctx, lambda a=execution: _status(sm, a), lambda st: st in _FINISHED,
               "the failed attempt finished", 120)
        time.sleep(10 * (attempt + 1))
    assert pending, f"the callback step never held the execution: last step {step!r}"

    first = uuid.uuid4().hex
    accepted = sm.stop_pipeline_execution(PipelineExecutionArn=execution, ClientRequestToken=first)
    assert accepted["PipelineExecutionArn"] == execution, (
        f"the first stop must answer the stopped execution's ARN; got {accepted!r}")
    _until(ctx, lambda: _status(sm, execution), lambda st: st == "Stopping",
           "PipelineExecutionStatus Stopping", 60)

    # The accepted stop's token, replayed.
    replay = sm.stop_pipeline_execution(PipelineExecutionArn=execution, ClientRequestToken=first)
    assert replay["PipelineExecutionArn"] == execution, (
        f"replaying the accepted stop's token must answer the same ARN; got {replay!r}")

    code, message = _refused(lambda: sm.stop_pipeline_execution(
        PipelineExecutionArn=execution, ClientRequestToken=uuid.uuid4().hex))
    assert code == "ValidationException", f"a new stop of a Stopping execution: got {code!r}"
    # The execution's ARN sits between these two fixed parts.
    assert message.startswith("Pipeline execution with ARN ") and message.endswith(
        " status 'Stopping'. Only pipelines with 'Executing' status can be stopped."
    ), f"a new stop of a Stopping execution: got {message!r}"

    assert _status(sm, execution) == "Stopping", "a refused stop must leave the execution Stopping"
    sm.send_pipeline_execution_step_success(CallbackToken=pending.pop(), OutputParameters=[])
    final = _until(ctx, lambda: _status(sm, execution), lambda st: st in _FINISHED,
                   "a finished execution", 240)
    assert final == "Succeeded", f"a Stopping execution answered with success ended {final!r}"
    held = _hold_step(sm, execution).get("StepStatus")
    assert held == "Succeeded", f"the answered callback step reads {held!r}, not Succeeded"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
