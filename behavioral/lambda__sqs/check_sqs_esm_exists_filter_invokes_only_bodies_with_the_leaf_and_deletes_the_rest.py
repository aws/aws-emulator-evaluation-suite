"""sqs-esm-exists-filter-invokes-only-bodies-with-the-leaf-and-deletes-the-rest."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-exists-filter-invokes-only-bodies-with-the-leaf-and-deletes-the-rest"
GROUP = "event-filtering"
SERVICES = ["lambda", "sqs"]

# Each JSON body beyond its label, keyed by the label the handler reports back.
_BODIES = [
    ("hit-string", {"priority": "high"}),
    ("miss-absent", {"urgency": "high"}),
    ("miss-intermediate", {"priority": {"level": "high"}}),
    ("hit-false", {"priority": False}),
]
_EXPECTED = {"hit-string", "hit-false"}
_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")

_HANDLER = """
import json, os
import boto3

_sqs = boto3.client("sqs")


def handler(event, context):
    for record in event["Records"]:
        _sqs.send_message(QueueUrl=os.environ["REPORT_URL"],
                          MessageBody=json.loads(record["body"])["label"])
    return len(event["Records"])
"""


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _queue(ctx, sqs, prefix: str) -> tuple[str, str]:
    """A standard queue deleted at cleanup: (url, arn)."""
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), Attributes={"VisibilityTimeout": "60"},
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _depth(sqs, url: str) -> dict:
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
             "ApproximateNumberOfMessagesDelayed"]
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
    return {n: int(attrs[n]) for n in names}


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _delete_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until it is gone, so its queue and role outlive it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("event source mapping still present 120 s after its delete")


def _retry_role(call, attempts: int = 10):
    """Run ``call`` through IAM propagation of a fresh role; only InvalidParameterValue retries."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == attempts - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    raise AssertionError("unreachable")


def _collect(sqs, url: str, into: list[str]) -> None:
    out = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for msg in out.get("Messages", []):
        into.append(msg["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An SQS mapping filter {"exists": true} on a JSON body field invokes the function only for
    bodies holding it as a leaf, false included, and removes absent- or object-field messages.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    """
    sqs = ctx.client("sqs")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    source_url, source_arn = _queue(ctx, sqs, "sim2real-xsvc-exq-src-")
    report_url, report_arn = _queue(ctx, sqs, "sim2real-xsvc-exq-rep-")

    role = ctx.unique_name("sim2real-xsvc-exq-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="queue-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": source_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                        "sqs:ChangeMessageVisibility"]},
            {"Effect": "Allow", "Resource": report_arn, "Action": "sqs:SendMessage"}]}))

    fn = ctx.unique_name("sim2real-xsvc-exq-fn-")
    _retry_role(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="app.handler", Role=role_arn,
        Code={"ZipFile": _zip(_HANDLER)}, Timeout=30, MemorySize=128,
        Environment={"Variables": {"REPORT_URL": report_url}}, Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pattern = {"body": {"priority": [{"exists": True}]}}
    mapping = _retry_role(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=source_arn, BatchSize=10,
        FilterCriteria={"Filters": [{"Pattern": json.dumps(pattern)}]}, Tags={"sim2real": CHECK}))
    uuid = mapping["UUID"]
    ctx.on_cleanup(lambda: _delete_mapping(lam, uuid))

    deadline = time.monotonic() + 180
    while True:
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state == "Enabled":
            break
        assert time.monotonic() < deadline, f"mapping state stayed {state!r}, expected 'Enabled'"
        time.sleep(2)

    for label, body in _BODIES:
        sqs.send_message(QueueUrl=source_url, MessageBody=json.dumps({"label": label, **body}))

    # The source queue settling at zero in every state is the barrier: a filtered message that
    # was kept would stay visible or in flight, and a matching one leaves only after its invoke.
    seen: list[str] = []
    deadline = time.monotonic() + 240
    zero_reads = 0
    depth: dict = {}
    while True:
        _collect(sqs, report_url, seen)
        depth = _depth(sqs, source_url)
        zero_reads = zero_reads + 1 if not any(depth.values()) and _EXPECTED <= set(seen) else 0
        if zero_reads == 3:
            break
        assert time.monotonic() < deadline, (
            f"source queue depth {depth!r} and reported labels {sorted(set(seen))!r} did not settle "
            f"at an empty queue with {sorted(_EXPECTED)!r} reported")
    for _ in range(5):
        _collect(sqs, report_url, seen)
        if not any(_depth(sqs, report_url).values()):
            break

    got = set(seen)
    assert got == _EXPECTED, (
        f"the function saw {sorted(got)!r}; expected exactly {sorted(_EXPECTED)!r} "
        f"(leaked: {sorted(got - _EXPECTED)!r}, missing: {sorted(_EXPECTED - got)!r})")
    assert depth == {"ApproximateNumberOfMessages": 0, "ApproximateNumberOfMessagesNotVisible": 0,
                     "ApproximateNumberOfMessagesDelayed": 0}, (
        f"filtered-out messages were not removed from the source queue: {depth!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
