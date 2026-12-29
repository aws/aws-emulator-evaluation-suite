"""pipes-fifo-target-dedup-id-path-collapses-records-sharing-its-value."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipes-fifo-target-dedup-id-path-collapses-records-sharing-its-value"
GROUP = "data-transformation"
SERVICES = ["pipes", "sqs"]

_TAG = {"sim2real": "pipes-fifo-dedup-path"}
_SHARED = "order-shared"
_LONE = "order-lone"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want: float, margin: float = 30.0) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - margin))


def _queue_arn(ctx, sqs, url: str, name: str) -> str:
    """The queue's ARN, asserted to be the SQS ARN of ``name`` in this account and Region."""
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn
    ), f"queue {name!r} reported QueueArn {arn!r}, not the SQS ARN of that queue"
    return arn


def _assert_queue_url(ctx, url: str, name: str) -> None:
    assert re.fullmatch(rf"https://\S+/{ctx.account}/{re.escape(name)}", url), (
        f"CreateQueue returned queue URL {url!r}, not one ending in the account and {name!r}"
    )


def _delete_pipe_and_wait(pipes, name: str, budget_s: float) -> None:
    """Delete the pipe and wait until it no longer describes, so its role outlives it."""
    try:
        pipes.delete_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = pipes.describe_pipe(Name=name)["CurrentState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe {name!r} still described as {state!r} after {budget_s}s")
        time.sleep(2)


def _delete_role(iam, role: str, policy: str) -> None:
    for undo, code in (
        (lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity"),
        (lambda: iam.delete_role(RoleName=role), "NoSuchEntity"),
    ):
        _teardown(undo, code)()


def _wait_running(ctx, pipes, name: str) -> None:
    deadline = time.monotonic() + _cap(ctx, 180.0)
    while True:
        state = pipes.describe_pipe(Name=name)["CurrentState"]
        if state == "RUNNING":
            return
        assert state in ("CREATING", "STARTING"), (
            f"pipe {name!r} reached {state!r} instead of RUNNING"
        )
        assert time.monotonic() < deadline, f"pipe {name!r} still {state!r}, never RUNNING"
        time.sleep(2)


def _drain(sqs, url: str) -> list[dict]:
    """One receive from the FIFO target; each message is deleted as soon as it is read."""
    msgs = sqs.receive_message(
        QueueUrl=url,
        MaxNumberOfMessages=10,
        WaitTimeSeconds=1,
        MessageSystemAttributeNames=["MessageDeduplicationId", "MessageGroupId"],
    ).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return msgs


def _record(msg: dict) -> dict:
    """The source record's JSON body carried inside the delivered pipe event."""
    return json.loads(json.loads(msg["Body"])["body"])


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Two source records whose deduplication-id path resolves to one value reach a FIFO target once;
    a third record with its own value is the control, and the collapsed record still leaves the source.
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    src_name = ctx.unique_name("sim2real-ppdd-src-")
    src_url = sqs.create_queue(
        QueueName=src_name,
        Attributes={"VisibilityTimeout": "60"},
        tags=_TAG,
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=src_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    _assert_queue_url(ctx, src_url, src_name)
    tgt_name = ctx.unique_name("sim2real-ppdd-tgt-") + ".fifo"
    tgt_url = sqs.create_queue(
        QueueName=tgt_name,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "false",
                    "DeduplicationScope": "queue", "FifoThroughputLimit": "perQueue"},
        tags=_TAG,
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=tgt_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    _assert_queue_url(ctx, tgt_url, tgt_name)
    src_arn = _queue_arn(ctx, sqs, src_url, src_name)
    tgt_arn = _queue_arn(ctx, sqs, tgt_url, tgt_name)

    role = ctx.unique_name("sim2real-ppdd-role-")
    policy = "pipe-queues"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _TAG["sim2real"]}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role, policy))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned ARN {role_arn!r}, not the IAM role ARN of {role!r}"
    )
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": src_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Resource": tgt_arn, "Action": ["sqs:SendMessage"]}]}))
    iam.get_waiter("role_exists").wait(RoleName=role, WaiterConfig={"Delay": 2, "MaxAttempts": 15})
    # IAM exposes no condition for a new role becoming assumable by a service; the pipe checks it
    # only after CreatePipe returns, so give it time first.
    # fixed-wait: IAM propagation of a new role to the service that assumes it
    time.sleep(12)

    pipe = ctx.unique_name("sim2real-ppdd-pipe-")
    pipes.create_pipe(
        Name=pipe, RoleArn=role_arn, Source=src_arn, Target=tgt_arn, DesiredState="RUNNING",
        SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
        TargetParameters={"SqsQueueParameters": {"MessageGroupId": "$.body.group",
                                                 "MessageDeduplicationId": "$.body.order"}},
        Tags=_TAG,
    )
    ctx.on_cleanup(lambda n=pipe: _delete_pipe_and_wait(pipes, n, _cap(ctx, 120.0, 10.0)))
    _wait_running(ctx, pipes, pipe)
    stored = pipes.describe_pipe(Name=pipe)["TargetParameters"]["SqsQueueParameters"]
    assert stored == {"MessageGroupId": "$.body.group", "MessageDeduplicationId": "$.body.order"}, (
        f"pipe {pipe!r} stored target parameters {stored!r}, not the two paths it was given"
    )

    sent = [
        {"order": _SHARED, "group": "g-first", "n": 1},
        {"order": _SHARED, "group": "g-second", "n": 2},
        {"order": _LONE, "group": "g-third", "n": 3},
    ]
    for rec in sent:
        sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps(rec))

    # The control: both deduplication ids reach the target.
    received: list[dict] = []
    start = time.monotonic()
    deadline = start + _cap(ctx, 150.0, 60.0)
    while {m["Attributes"]["MessageDeduplicationId"] for m in received} != {_SHARED, _LONE}:
        assert time.monotonic() < deadline, (
            f"the FIFO target held only deduplication ids "
            f"{sorted(m['Attributes']['MessageDeduplicationId'] for m in received)!r}; expected "
            f"both {_SHARED!r} and {_LONE!r}"
        )
        received.extend(_drain(sqs, tgt_url))
    latency = time.monotonic() - start

    # Within the deduplication interval the second record sharing a value is never delivered.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        received.extend(_drain(sqs, tgt_url))

    by_id: dict[str, list[dict]] = {}
    for m in received:
        by_id.setdefault(m["Attributes"]["MessageDeduplicationId"], []).append(_record(m))
    assert sorted(by_id) == [_LONE, _SHARED], (
        f"the target received deduplication ids {sorted(by_id)!r}, expected {[_LONE, _SHARED]!r}"
    )
    shared = by_id[_SHARED]
    assert len(shared) == 1, (
        f"{len(shared)} messages with deduplication id {_SHARED!r} reached the FIFO target, "
        f"expected one: {shared!r}"
    )
    assert shared[0]["n"] in (1, 2), f"the {_SHARED!r} message carried {shared[0]!r}"
    group_of = {m["Attributes"]["MessageDeduplicationId"]: m["Attributes"]["MessageGroupId"]
                for m in received}
    expected_group = {1: "g-first", 2: "g-second"}[shared[0]["n"]]
    assert group_of[_SHARED] == expected_group, (
        f"the delivered {_SHARED!r} record {shared[0]!r} is in group {group_of[_SHARED]!r}, "
        f"expected {expected_group!r} resolved from that same record"
    )
    assert by_id[_LONE] == [sent[2]], (
        f"the {_LONE!r} control arrived as {by_id[_LONE]!r}, expected exactly {[sent[2]]!r}"
    )
    assert group_of[_LONE] == "g-third", (
        f"the {_LONE!r} control is in group {group_of[_LONE]!r}, expected 'g-third'"
    )

    # The collapsed send counts as delivered: the pipe removes all three records from the source.
    drain_deadline = time.monotonic() + _cap(ctx, 120.0, 40.0)
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=src_url, AttributeNames=names)["Attributes"]
        if all(attrs[a] == "0" for a in names):
            break
        assert time.monotonic() < drain_deadline, (
            f"the source still reports {attrs!r}; the record whose send was deduplicated was not "
            f"removed from it"
        )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
