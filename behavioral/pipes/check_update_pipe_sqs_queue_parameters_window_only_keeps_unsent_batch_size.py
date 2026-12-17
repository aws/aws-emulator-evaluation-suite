"""update-pipe-sqs-queue-parameters-window-only-keeps-unsent-batch-size."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pipe-sqs-queue-parameters-window-only-keeps-unsent-batch-size"
GROUP = "update"
SERVICES = ["pipes"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_PATTERN = json.dumps({"body": {"kind": ["wanted"]}})


def _gone(undo, *missing: str):
    """Teardown that raises unless ``undo`` succeeds or answers one of ``missing``."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _bounded(limit_s: float, ctx) -> float:
    left = ctx.time_left()
    return limit_s if left is None else max(5.0, min(limit_s, left - 20.0))


def _make_queue(ctx, sqs, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-upr-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), arn
    return url, arn


def _make_role(ctx, iam, source_arn: str, target_arn: str) -> str:
    name = ctx.unique_name("sim2real-upr-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop() -> None:
        _gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="pipe-io"), "NoSuchEntity")()
        _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop)
    iam.put_role_policy(RoleName=name, PolicyName="pipe-io", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": source_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Resource": target_arn, "Action": "sqs:SendMessage"},
        ],
    }))
    return arn


def _delete_pipe_until_gone(pipes, name: str, budget_s: float) -> None:
    """Delete the pipe, riding out a transition, and poll until DescribePipe answers NotFound."""
    deadline = time.monotonic() + budget_s
    issued = False
    while time.monotonic() < deadline:
        try:
            if not issued:
                pipes.delete_pipe(Name=name)
                issued = True
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException":
                raise
        time.sleep(2)
    raise AssertionError(f"pipe {name} still present {budget_s:.0f} s after DeletePipe")


def _create_pipe(ctx, pipes, **kwargs) -> dict:
    """CreatePipe, retried with backoff while the new role is not yet assumable by the service."""
    delay = 1.0
    for attempt in range(10):
        try:
            resp = pipes.create_pipe(**kwargs)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    ctx.on_cleanup(lambda n=kwargs["Name"]: _delete_pipe_until_gone(pipes, n, 45.0))
    return resp


def _settle(ctx, pipes, name: str, done) -> dict:
    """Poll DescribePipe until ``done(desc)`` holds."""
    deadline = time.monotonic() + _bounded(240.0, ctx)
    last = None
    while True:
        last = pipes.describe_pipe(Name=name)
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(
                f"pipe {name} did not settle: CurrentState={last.get('CurrentState')!r} "
                f"StateReason={last.get('StateReason')!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdatePipe sending SqsQueueParameters with only a new batching window changes that window and
    keeps the unsent BatchSize and FilterCriteria at the values the pipe was created with.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_UpdatePipe.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    _, src_arn = _make_queue(ctx, sqs, "src")
    _, dst_arn = _make_queue(ctx, sqs, "dst")
    role_arn = _make_role(ctx, iam, src_arn, dst_arn)

    name = ctx.unique_name("sim2real-upr-")
    filters = {"Filters": [{"Pattern": _PATTERN}]}
    _create_pipe(
        ctx, pipes, Name=name, RoleArn=role_arn, Source=src_arn, Target=dst_arn,
        DesiredState="STOPPED",
        SourceParameters={
            "FilterCriteria": filters,
            "SqsQueueParameters": {"BatchSize": 4, "MaximumBatchingWindowInSeconds": 20},
        },
        Tags={"sim2real": CHECK},
    )
    before = _settle(ctx, pipes, name, lambda d: d["CurrentState"] == "STOPPED")
    assert before["SourceParameters"]["SqsQueueParameters"] == {
        "BatchSize": 4, "MaximumBatchingWindowInSeconds": 20,
    }, f"created SqsQueueParameters read back as {before['SourceParameters']['SqsQueueParameters']!r}"

    pipes.update_pipe(
        Name=name, RoleArn=role_arn,
        SourceParameters={"SqsQueueParameters": {"MaximumBatchingWindowInSeconds": 7}},
    )
    after = _settle(
        ctx, pipes, name,
        lambda d: d["CurrentState"] == "STOPPED"
        and d["SourceParameters"].get("SqsQueueParameters", {}).get("MaximumBatchingWindowInSeconds") == 7,
    )
    got = after["SourceParameters"]
    assert got["SqsQueueParameters"] == {"BatchSize": 4, "MaximumBatchingWindowInSeconds": 7}, (
        f"SqsQueueParameters after sending only the window: {got['SqsQueueParameters']!r}; "
        "expected the new window beside the unsent BatchSize 4"
    )
    assert got.get("FilterCriteria") == filters, (
        f"FilterCriteria, which the update did not send, became {got.get('FilterCriteria')!r}"
    )
    assert after["Target"] == dst_arn, f"Target moved to {after['Target']!r}"

    _delete_pipe_until_gone(pipes, name, 150.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
