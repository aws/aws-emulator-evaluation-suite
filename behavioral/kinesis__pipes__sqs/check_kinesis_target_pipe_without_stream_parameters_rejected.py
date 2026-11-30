"""kinesis-target-pipe-without-stream-parameters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-target-pipe-without-stream-parameters-rejected"
GROUP = "targets"
SERVICES = ["kinesis", "pipes", "sqs"]

_FIELD = "TargetParameters.KinesisStreamParameters"
_REASON = "Missing required target parameter."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on failure; only ``not_found`` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The ClientError ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _settled_state(pipes, name: str) -> str:
    """The pipe's state once it leaves every transitional state."""
    end = time.monotonic() + 50
    while (state := pipes.describe_pipe(Name=name)["CurrentState"]) in {
            "CREATING", "STARTING", "STOPPING", "UPDATING"}:
        if time.monotonic() > end:
            raise AssertionError(f"pipe stayed {state!r}")
        time.sleep(2)
    return state


def _remove_pipe(pipes, name: str) -> None:
    _settled_state(pipes, name)
    pipes.delete_pipe(Name=name)
    end = time.monotonic() + 50
    while True:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("pipe still described after its delete")
        time.sleep(2)


def _remove_stream(kin, name: str) -> None:
    kin.delete_stream(StreamName=name)
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePipe to a Kinesis stream with no KinesisStreamParameters is refused naming the
    missing target parameter, and creates no pipe; the same call with a PartitionKey succeeds.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeTargetKinesisStreamParameters.html
    """
    kin = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    stream = ctx.unique_name("sim2real-xsvc-nokp-")
    kin.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _remove_stream(kin, stream), "ResourceNotFoundException"))
    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-nokp-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    kin.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 25})
    stream_arn = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]

    role = ctx.unique_name("sim2real-xsvc-nokp-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": queue_arn,
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
        {"Effect": "Allow", "Resource": stream_arn, "Action": ["kinesis:PutRecords"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="relay", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="relay"), "NoSuchEntity"))

    refused_name = ctx.unique_name("sim2real-xsvc-nokp-")[:64]
    # Registered before the call: a target that wrongly accepts it leaves a pipe to delete.
    ctx.on_cleanup(_teardown(lambda: _remove_pipe(pipes, refused_name), "NotFoundException"))
    exc = _refusal(lambda: pipes.create_pipe(
        Name=refused_name, RoleArn=role_arn, Source=queue_arn, Target=stream_arn,
        DesiredState="STOPPED", Tags={"sim2real": CHECK}))
    err = exc.response["Error"]
    assert err["Code"] == "ValidationException", f"the refusal was {err!r}"
    expected = {"ValidationErrorFields": [{"Name": _FIELD, "Message": _REASON}]}
    assert json.loads(err["Message"]) == expected, f"the refusal said {err['Message']!r}"
    assert exc.response.get("fieldList") == [{"name": _FIELD, "message": _REASON}], (
        f"the refusal's fieldList was {exc.response.get('fieldList')!r}")
    gone = _refusal(lambda: pipes.describe_pipe(Name=refused_name))
    assert gone.response["Error"]["Code"] == "NotFoundException", (
        f"describing the refused pipe gave {gone.response['Error']!r}")

    control_name = ctx.unique_name("sim2real-xsvc-nokp-")[:64]
    pipes.create_pipe(
        Name=control_name, RoleArn=role_arn, Source=queue_arn, Target=stream_arn,
        DesiredState="STOPPED", Tags={"sim2real": CHECK},
        TargetParameters={"KinesisStreamParameters": {"PartitionKey": "orders"}})
    ctx.on_cleanup(_teardown(lambda: _remove_pipe(pipes, control_name), "NotFoundException"))
    state = _settled_state(pipes, control_name)
    assert state == "STOPPED", f"the control pipe settled {state!r}, not STOPPED"
    kept = pipes.describe_pipe(Name=control_name)["TargetParameters"]
    assert kept == {"KinesisStreamParameters": {"PartitionKey": "orders"}}, (
        f"the control pipe stored target parameters {kept!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
