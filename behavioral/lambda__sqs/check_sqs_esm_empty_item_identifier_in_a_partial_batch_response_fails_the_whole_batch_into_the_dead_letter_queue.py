"""sqs-esm-empty-item-identifier-in-a-partial-batch-response-fails-the-whole-batch-into-the-dead-letter-queue."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-empty-item-identifier-in-a-partial-batch-response-fails-the-whole-batch-into-the-dead-letter-queue"
GROUP = "partial-batch-response"
SERVICES = ["lambda", "sqs"]

_HANDLER = '''
import os


def handler(event, context):
    malformed = ":" + os.environ["MALFORMED_SOURCE"]
    if any(r["eventSourceARN"].endswith(malformed) for r in event["Records"]):
        return {"batchItemFailures": [{"itemIdentifier": ""}]}
    failed = [r["messageId"] for r in event["Records"] if r["body"].startswith("reject-")]
    return {"batchItemFailures": [{"itemIdentifier": m} for m in failed]}
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_WAIT_S = 240.0
_TAG = {"sim2real": "lambda-sqs-partial-batch"}


def _budget(ctx, cap_s: float) -> float:
    """``cap_s``, cut to what the check has left less a margin for its teardown."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 60.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _delete_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _delete_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until it is gone, so neither end is removed under it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 90.0
    while time.monotonic() < deadline:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError("event source mapping still present 90 s after its delete")


def _retry_while(fn, code: str, attempts: int = 10):
    """Call ``fn``, backing off while IAM propagation makes AWS answer ``code``."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 10.0)
    raise AssertionError("unreachable")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("handler.py", _HANDLER)
    return buf.getvalue()


def _drain(sqs, url: str) -> list[dict]:
    """One receive of up to ten messages, each deleted once read."""
    got = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
        AttributeNames=["All"], MessageAttributeNames=["All"],
    ).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


def _collect(ctx, sqs, url: str, want: set[str]) -> tuple[float, dict[str, dict]]:
    """Messages read from ``url`` until every body in ``want`` has arrived; the seconds it took."""
    start = time.monotonic()
    deadline = start + _budget(ctx, _WAIT_S)
    seen: dict[str, dict] = {}
    while not want <= set(seen):
        assert time.monotonic() < deadline, (
            f"dead-letter queue held {sorted(seen)!r}, still missing {sorted(want - set(seen))!r}"
        )
        for m in _drain(sqs, url):
            seen[m["Body"]] = m
    return time.monotonic() - start, seen


def _wait_empty(ctx, sqs, url: str) -> None:
    """Poll until the queue reports no visible and no in-flight message on three reads in a row."""
    deadline = time.monotonic() + _budget(ctx, _WAIT_S)
    quiet = 0
    while quiet < 3:
        attrs = sqs.get_queue_attributes(
            QueueUrl=url,
            AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
        )["Attributes"]
        held = int(attrs["ApproximateNumberOfMessages"]) + int(
            attrs["ApproximateNumberOfMessagesNotVisible"])
        quiet = quiet + 1 if held == 0 else 0
        assert time.monotonic() < deadline, f"source queue still holds {held} message(s)"
        if quiet < 3:
            time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A partial batch response naming an empty itemIdentifier fails the whole batch: the success
    lands in the dead-letter queue too, intact, while a well-formed twin redrives only the named one.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-errorhandling.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    base = ctx.unique_name("sim2real-xsvc-pbr-")
    role = f"{base}-role"
    fn = f"{base}-fn"

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))

    queues: dict[str, tuple[str, str]] = {}
    for label in ("malformed-dlq", "wellformed-dlq"):
        name = f"{base}-{label}"
        url = sqs.create_queue(QueueName=name, tags=_TAG)["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
        arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        queues[label] = (url, arn)
    for label in ("malformed", "wellformed"):
        name = f"{base}-{label}"
        redrive = {"deadLetterTargetArn": queues[f"{label}-dlq"][1], "maxReceiveCount": "1"}
        url = sqs.create_queue(QueueName=name, tags=_TAG, Attributes={
            "VisibilityTimeout": "15", "RedrivePolicy": json.dumps(redrive)})["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
        arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        queues[label] = (url, arn)

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
             "Resource": [queues["malformed"][1], queues["wellformed"][1]]},
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                           "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}:*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="consume", PolicyDocument=json.dumps(policy))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _retry_while(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="handler.handler",
        Code={"ZipFile": _zip()}, Timeout=5, Tags=_TAG,
        Environment={"Variables": {"MALFORMED_SOURCE": f"{base}-malformed"}},
    ), "InvalidParameterValueException")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    bodies: dict[str, tuple[str, str]] = {}
    for label in ("malformed", "wellformed"):
        token = ctx.unique_name("")
        reject, accept = f"reject-{label}-{token}", f"accept-{label}-{token}"
        bodies[label] = (reject, accept)
        sent = sqs.send_message_batch(QueueUrl=queues[label][0], Entries=[
            {"Id": "r", "MessageBody": reject,
             "MessageAttributes": {"tracer": {"DataType": "String", "StringValue": f"r-{token}"}}},
            {"Id": "a", "MessageBody": accept,
             "MessageAttributes": {"tracer": {"DataType": "String", "StringValue": f"a-{token}"}}},
        ])
        assert not sent.get("Failed"), f"SendMessageBatch refused entries: {sent.get('Failed')!r}"

    for label in ("malformed", "wellformed"):
        uuid = _retry_while(lambda a=queues[label][1]: lam.create_event_source_mapping(
            FunctionName=fn, EventSourceArn=a, BatchSize=10,
            FunctionResponseTypes=["ReportBatchItemFailures"],
        ), "InvalidParameterValueException")["UUID"]
        ctx.on_cleanup(lambda u=uuid: _delete_mapping(lam, u))

    _, well_dlq = _collect(ctx, sqs, queues["wellformed-dlq"][0], {bodies["wellformed"][0]})
    _, bad_dlq = _collect(ctx, sqs, queues["malformed-dlq"][0], set(bodies["malformed"]))

    assert set(bad_dlq) == set(bodies["malformed"]), (
        f"the empty-identifier batch redrove {sorted(bad_dlq)!r}, expected both of its messages"
    )
    for body in bodies["malformed"]:
        moved = bad_dlq[body]
        tracer = moved["MessageAttributes"]["tracer"]
        want = ("r-" if body.startswith("reject-") else "a-") + body.rsplit("-", 1)[1]
        assert tracer == {"StringValue": want, "DataType": "String"}, (
            f"the redriven copy of {body!r} carries tracer {tracer!r}, expected {want!r}"
        )
        source = moved["Attributes"].get("DeadLetterQueueSourceArn")
        assert source == queues["malformed"][1], (
            f"the redriven copy names source {source!r}, not the queue it was sent to"
        )
    _wait_empty(ctx, sqs, queues["malformed"][0])

    # The well-formed twin: the success is deleted, so its source drains with only the named
    # message redriven; once drained the success can no longer reach the dead-letter queue.
    _wait_empty(ctx, sqs, queues["wellformed"][0])
    for m in _drain(sqs, queues["wellformed-dlq"][0]):
        well_dlq[m["Body"]] = m
    assert set(well_dlq) == {bodies["wellformed"][0]}, (
        f"the well-formed batch redrove {sorted(well_dlq)!r}, expected only the named failure"
    )
    named = well_dlq[bodies["wellformed"][0]]
    assert named["Attributes"].get("DeadLetterQueueSourceArn") == queues["wellformed"][1], (
        f"the named failure's copy names source {named['Attributes'].get('DeadLetterQueueSourceArn')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
