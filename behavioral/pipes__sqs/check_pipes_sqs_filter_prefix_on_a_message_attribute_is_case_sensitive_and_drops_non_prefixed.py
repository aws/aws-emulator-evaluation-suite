"""pipes-sqs-filter-prefix-on-a-message-attribute-is-case-sensitive-and-drops-non-prefixed."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipes-sqs-filter-prefix-on-a-message-attribute-is-case-sensitive-and-drops-non-prefixed"
GROUP = "filter-grammar"
SERVICES = ["pipes", "sqs"]

_TAG = {"sim2real": "pipes-filter-prefix"}

# messageAttributes.region.stringValue against {"prefix": "eu-"}: a value starting with the
# prefix, and the prefix alone, match; another casing, the prefix later in the value, and a missing
# attribute do not.
_PATTERN = {"messageAttributes": {"region": {"stringValue": [{"prefix": "eu-"}]}}}
_CASES = {
    "prefixed": ({}, {"region": {"DataType": "String", "StringValue": "eu-west"}}, True),
    "prefix-only": ({}, {"region": {"DataType": "String", "StringValue": "eu-"}}, True),
    "upper": ({}, {"region": {"DataType": "String", "StringValue": "EU-west"}}, False),
    "inside": ({}, {"region": {"DataType": "String", "StringValue": "xeu-west"}}, False),
    "absent": ({"region": "eu-west"}, {}, False),
}


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_queue(ctx, sqs, label):
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    url = sqs.create_queue(QueueName=name, Attributes={"VisibilityTimeout": "30"}, tags=_TAG)[
        "QueueUrl"
    ]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    return url, arn


def _make_role(ctx, iam, source_arn, target_arn):
    name = ctx.unique_name("sim2real-xsvc-pipe-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "pipes.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
                "Resource": source_arn,
            },
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": target_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="queues", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="queues"), "NoSuchEntity"
        )
    )
    return arn


def _pipe_gone(pipes, name, budget_s):
    """Delete the pipe if it exists and poll DescribePipe until it answers NotFoundException."""
    deadline = time.monotonic() + budget_s
    attempt = 0
    while True:
        try:
            state = pipes.describe_pipe(Name=name)["CurrentState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if state != "DELETING":
            try:
                pipes.delete_pipe(Name=name)
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    return
                attempt += 1
                if code != "ConflictException" or attempt > 8:
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe still in state {state!r} {budget_s:.0f}s after DeletePipe")
        time.sleep(2)


def _create_pipe(pipes, **kwargs):
    """CreatePipe, retried only while the new role is not yet visible to the service."""
    for attempt in range(10):
        try:
            return pipes.create_pipe(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _wait_running(pipes, name, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        desc = pipes.describe_pipe(Name=name)
        if desc["CurrentState"] == "RUNNING":
            return desc
        assert desc["CurrentState"] in ("CREATING", "STARTING"), (
            f"pipe left creation in state {desc['CurrentState']!r}: {desc.get('StateReason')!r}"
        )
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe not RUNNING after {budget_s:.0f}s: {desc['CurrentState']!r}")
        time.sleep(2)


def _drain(sqs, url, wait_s=2):
    """Receive and delete one batch from ``url``, returning the parsed target bodies."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=wait_s).get(
        "Messages", []
    )
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in got]


def _source_empty(sqs, url):
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return attrs["ApproximateNumberOfMessages"] == "0" and (
        attrs["ApproximateNumberOfMessagesNotVisible"] == "0"
    )


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A pipe filter's prefix on a message attribute forwards values that begin with it, the prefix
    alone included, and consumes without forwarding another casing, a later occurrence and a record
    whose body, not attributes, holds the value.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-event-filtering.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    pipes = ctx.client("pipes")

    src_url, src_arn = _make_queue(ctx, sqs, "src")
    dst_url, dst_arn = _make_queue(ctx, sqs, "dst")
    role_arn = _make_role(ctx, iam, src_arn, dst_arn)

    pipe = ctx.unique_name("sim2real-xsvc-pipe-")
    _create_pipe(
        pipes,
        Name=pipe,
        RoleArn=role_arn,
        Source=src_arn,
        Target=dst_arn,
        SourceParameters={
            "SqsQueueParameters": {"BatchSize": 10},
            "FilterCriteria": {"Filters": [{"Pattern": json.dumps(_PATTERN)}]},
        },
        Tags=_TAG,
    )
    ctx.on_cleanup(lambda: _pipe_gone(pipes, pipe, 50))
    desc = _wait_running(pipes, pipe, 240)
    stored = json.loads(desc["SourceParameters"]["FilterCriteria"]["Filters"][0]["Pattern"])
    assert stored == _PATTERN, f"DescribePipe returned pattern {stored!r}, sent {_PATTERN!r}"

    run_id = ctx.unique_name("r-")
    sent = {}
    for case, (fields, attrs, _) in _CASES.items():
        body = json.dumps({**fields, "case": case, "run": run_id})
        extra = {"MessageAttributes": attrs} if attrs else {}
        msg_id = sqs.send_message(QueueUrl=src_url, MessageBody=body, **extra)["MessageId"]
        sent[case] = (msg_id, body)
    wanted = {c for c, (_, _, match) in _CASES.items() if match}

    # Every matching record arrives; anything else seen on the way is kept for the final assertion.
    delivered = []
    start = time.monotonic()
    while not wanted <= {json.loads(e["body"])["case"] for e in delivered}:
        assert time.monotonic() - start < 240, (
            f"matching records missing at the target after 240s; got "
            f"{sorted(json.loads(e['body'])['case'] for e in delivered)!r}, want {sorted(wanted)!r}"
        )
        delivered.extend(_drain(sqs, dst_url))
    latency = time.monotonic() - start

    # The non-matching records leave the source too: the pipe read and dropped them.
    deadline = time.monotonic() + 180
    while not _source_empty(sqs, src_url):
        assert time.monotonic() < deadline, "the source queue still holds records after 180s"
        delivered.extend(_drain(sqs, dst_url, wait_s=1))

    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        delivered.extend(_drain(sqs, dst_url))

    cases = {json.loads(e["body"])["case"] for e in delivered}
    assert cases == wanted, (
        f"the target received cases {sorted(cases)!r}; only {sorted(wanted)!r} match "
        f"begin with 'eu-' in the region attribute"
    )
    for env in delivered:
        case = json.loads(env["body"])["case"]
        assert (env["messageId"], env["body"]) == sent[case], (
            f"record for {case!r} reached the target as id {env['messageId']!r} body "
            f"{env['body']!r}, not the source message sent"
        )

    _pipe_gone(pipes, pipe, 120)
    try:
        pipes.describe_pipe(Name=pipe)
        raise AssertionError("DescribePipe still answered after the pipe was deleted")
    except ClientError as exc:
        code, msg = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        assert code == "NotFoundException", f"DescribePipe on the deleted pipe gave code {code!r}"
        assert msg.startswith("Pipe ") and msg.endswith(" does not exist.") and pipe in msg, (
            f"DescribePipe on the deleted pipe gave message {msg!r}, not one naming the pipe"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
