"""pipes-fifo-target-content-dedup-hashes-the-rendered-payload-not-the-source-body."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipes-fifo-target-content-dedup-hashes-the-rendered-payload-not-the-source-body"
GROUP = "data-transformation"
SERVICES = ["pipes", "sqs"]

_TAG = {"sim2real": "pipes-fifo-content-dedup"}
_SAME = json.dumps({"item": "same-sku"})
_OTHER = json.dumps({"item": "other-sku"})
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _queue(ctx, sqs, kind: str, fifo: bool) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-ppcd-{kind}-")
    attrs = {"VisibilityTimeout": "60"}
    if fifo:
        name += ".fifo"
        attrs = {"FifoQueue": "true", "ContentBasedDeduplication": "true",
                 "DeduplicationScope": "queue", "FifoThroughputLimit": "perQueue"}
    url = sqs.create_queue(QueueName=name, Attributes=attrs, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https://\S+/{ctx.account}/{re.escape(name)}", url), (
        f"CreateQueue returned queue URL {url!r}, not one ending in the account and {name!r}"
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn
    ), f"queue {name!r} reported QueueArn {arn!r}, not the SQS ARN of that queue"
    return url, arn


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
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                 lambda: iam.delete_role(RoleName=role)):
        _teardown(undo, "NoSuchEntity")()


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


def _drain(sqs, url: str) -> list[str]:
    """Bodies of one receive from a target queue; each message is deleted once read."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get(
        "Messages", []
    )
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [m["Body"] for m in msgs]


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A content-deduplicating FIFO target hashes what the pipe sends: identical source bodies rendered
    by an input template to identical text arrive once, while under the default payload, which
    carries each record's own message id, both arrive."""
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    tpl_src, tpl_src_arn = _queue(ctx, sqs, "tsrc", fifo=False)
    tpl_tgt, tpl_tgt_arn = _queue(ctx, sqs, "ttgt", fifo=True)
    raw_src, raw_src_arn = _queue(ctx, sqs, "rsrc", fifo=False)
    raw_tgt, raw_tgt_arn = _queue(ctx, sqs, "rtgt", fifo=True)

    role = ctx.unique_name("sim2real-ppcd-role-")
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
            {"Effect": "Allow", "Resource": [tpl_src_arn, raw_src_arn],
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Resource": [tpl_tgt_arn, raw_tgt_arn],
             "Action": ["sqs:SendMessage"]}]}))
    iam.get_waiter("role_exists").wait(RoleName=role, WaiterConfig={"Delay": 2, "MaxAttempts": 15})
    # IAM exposes no condition for a new role becoming assumable by a service; the pipe checks it
    # only after CreatePipe returns, so give it time first.
    # fixed-wait: IAM propagation of a new role to the service that assumes it
    time.sleep(12)

    target_params = {"SqsQueueParameters": {"MessageGroupId": "sku-group"}}
    tpl_pipe = ctx.unique_name("sim2real-ppcd-tpl-")
    pipes.create_pipe(
        Name=tpl_pipe, RoleArn=role_arn, Source=tpl_src_arn, Target=tpl_tgt_arn,
        DesiredState="RUNNING", SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
        TargetParameters={**target_params, "InputTemplate": '{"sku": <$.body.item>}'}, Tags=_TAG,
    )
    ctx.on_cleanup(lambda n=tpl_pipe: _delete_pipe_and_wait(pipes, n, _cap(ctx, 120.0, 10.0)))
    raw_pipe = ctx.unique_name("sim2real-ppcd-raw-")
    pipes.create_pipe(
        Name=raw_pipe, RoleArn=role_arn, Source=raw_src_arn, Target=raw_tgt_arn,
        DesiredState="RUNNING", SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
        TargetParameters=target_params, Tags=_TAG,
    )
    ctx.on_cleanup(lambda n=raw_pipe: _delete_pipe_and_wait(pipes, n, _cap(ctx, 120.0, 10.0)))
    _wait_running(ctx, pipes, tpl_pipe)
    _wait_running(ctx, pipes, raw_pipe)

    tpl_sent = [sqs.send_message(QueueUrl=tpl_src, MessageBody=b)["MessageId"]
                for b in (_SAME, _SAME, _OTHER)]
    raw_sent = {sqs.send_message(QueueUrl=raw_src, MessageBody=_SAME)["MessageId"]
                for _ in range(2)}
    assert all(re.fullmatch(_UUID, m) for m in [*tpl_sent, *raw_sent]), (
        f"the source queues minted message ids {tpl_sent!r} and {sorted(raw_sent)!r}, "
        f"expected each in the lowercase UUID form"
    )
    assert len(set(tpl_sent)) == 3 and len(raw_sent) == 2, (
        f"the source queues minted ids {tpl_sent!r} and {sorted(raw_sent)!r}, expected distinct"
    )

    # Default payload: each delivered event names its own source record, so both identical bodies
    # reach the target as distinct messages.
    raw_seen: dict[str, dict] = {}
    start = time.monotonic()
    deadline = start + _cap(ctx, 150.0, 90.0)
    while set(raw_seen) != raw_sent:
        assert time.monotonic() < deadline, (
            f"the default-payload target named source records {sorted(raw_seen)!r}; expected "
            f"both of {sorted(raw_sent)!r}"
        )
        for body in _drain(sqs, raw_tgt):
            event = json.loads(body)
            raw_seen[event["messageId"]] = event
    assert all(e["body"] == _SAME for e in raw_seen.values()), (
        f"the default-payload events carried bodies {[e['body'] for e in raw_seen.values()]!r}, "
        f"expected {_SAME!r} each"
    )

    # Template payload: the two identical bodies render to one text, so the target keeps one.
    tpl_seen: list[str] = []
    while {json.loads(b)["sku"] for b in tpl_seen} != {"same-sku", "other-sku"}:
        assert time.monotonic() < deadline, (
            f"the template target held {tpl_seen!r}; expected both rendered skus"
        )
        tpl_seen.extend(_drain(sqs, tpl_tgt))
    latency = time.monotonic() - start
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        tpl_seen.extend(_drain(sqs, tpl_tgt))
    rendered = sorted(json.loads(b)["sku"] for b in tpl_seen)
    assert rendered == ["other-sku", "same-sku"], (
        f"the content-deduplicating target received rendered skus {rendered!r}; the two identical "
        f"renderings must collapse to one beside the distinct one"
    )

    # The collapsed send still counts as delivered: the source keeps no record.
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    drain_deadline = time.monotonic() + _cap(ctx, 120.0, 40.0)
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=tpl_src, AttributeNames=names)["Attributes"]
        if all(attrs[a] == "0" for a in names):
            break
        assert time.monotonic() < drain_deadline, (
            f"the template pipe's source still reports {attrs!r}; the record whose rendering was "
            f"deduplicated was not removed from it"
        )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
