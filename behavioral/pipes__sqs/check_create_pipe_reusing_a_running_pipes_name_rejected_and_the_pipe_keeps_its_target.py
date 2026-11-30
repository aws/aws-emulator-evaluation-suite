"""create-pipe-reusing-a-running-pipes-name-rejected-and-the-pipe-keeps-its-target."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-pipe-reusing-a-running-pipes-name-rejected-and-the-pipe-keeps-its-target"
GROUP = "pipes-sqs-source"
SERVICES = ["pipes", "sqs"]

_TAG = {"sim2real": "pipes-name-reuse"}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected CreatePipe to be refused, it returned {result!r}")


def _queue(ctx, sqs, label: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-{label}-")[:80],
                           tags=dict(_TAG))["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _gone(pipes, name: str) -> None:
    """Delete the pipe and wait for not-found, so the role and queues it uses outlive it."""
    _teardown(lambda: pipes.delete_pipe(Name=name), "NotFoundException")()
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(5)
    raise AssertionError(f"pipe {name!r} still present 120s after DeletePipe")


def _bodies(sqs, url: str) -> list[str]:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    out = []
    for m in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        out.append(json.loads(m["Body"])["body"])
    return out


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CreatePipe naming a running pipe is refused with ConflictException, and the existing pipe
    still delivers to its own target while the target the refused call named stays empty.
    """
    pipes = ctx.client("pipes")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    src_url, src_arn = _queue(ctx, sqs, "reusesrc")
    keep_url, keep_arn = _queue(ctx, sqs, "reusekeep")
    other_url, other_arn = _queue(ctx, sqs, "reuseother")

    role = ctx.unique_name("sim2real-xsvc-reuserole-")[:64]
    role_arn = iam.create_role(RoleName=role, Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
                               AssumeRolePolicyDocument=json.dumps({
                                   "Version": "2012-10-17", "Statement": [{
                                       "Effect": "Allow",
                                       "Principal": {"Service": "pipes.amazonaws.com"},
                                       "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]

    def _drop_role():
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="pipe"),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()

    ctx.on_cleanup(_drop_role)
    iam.put_role_policy(RoleName=role, PolicyName="pipe", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": src_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": [keep_arn, other_arn]}]}))

    name = ctx.unique_name("sim2real-xsvc-reuse-")[:64]
    # CreatePipe refuses a role pipes cannot assume yet; retry only that refusal, with backoff.
    for attempt in range(10):
        try:
            pipes.create_pipe(Name=name, RoleArn=role_arn, Source=src_arn, Target=keep_arn,
                              Tags=dict(_TAG))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(lambda: _gone(pipes, name))

    deadline = time.monotonic() + 300
    while (state := pipes.describe_pipe(Name=name)["CurrentState"]) != "RUNNING":
        assert state in ("CREATING", "STARTING"), f"pipe reached {state!r}, not RUNNING"
        assert time.monotonic() < deadline, f"pipe not RUNNING after 300s; last state {state!r}"
        time.sleep(5)

    code, message = _refused(lambda: pipes.create_pipe(
        Name=name, RoleArn=role_arn, Source=src_arn, Target=other_arn, Tags=dict(_TAG)))
    assert (code, message) == ("ConflictException", f"Pipe {name} already exists."), (
        f"CreatePipe on a taken name answered {(code, message)!r}"
    )

    described = pipes.describe_pipe(Name=name)
    assert (described["Target"], described["CurrentState"]) == (keep_arn, "RUNNING"), (
        f"after the refused create the pipe reports state {described['CurrentState']!r} and "
        f"{'its own' if described['Target'] == keep_arn else 'another'} target"
    )

    marker = ctx.unique_name("reuse-")
    sqs.send_message(QueueUrl=src_url, MessageBody=marker)
    started = time.monotonic()
    kept: list[str] = []
    while marker not in kept:
        assert time.monotonic() - started < 180, f"the pipe's own target got {kept!r} in 180s"
        kept.extend(_bodies(sqs, keep_url))
    latency = time.monotonic() - started
    assert kept == [marker], f"the pipe's own target received {kept!r}, expected the one marker"

    end = time.monotonic() + max(10.0, 3 * latency)
    strays: list[str] = []
    while time.monotonic() < end:
        strays.extend(_bodies(sqs, other_url))
    assert strays == [], f"the refused pipe's target received {strays!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
