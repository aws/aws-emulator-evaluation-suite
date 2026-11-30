"""sqs-esm-non-json-and-json-scalar-bodies-arrive-as-the-exact-string."""
from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-non-json-and-json-scalar-bodies-arrive-as-the-exact-string"
GROUP = "event-source-mapping"
SERVICES = ["lambda", "sqs"]

# Free text, broken JSON, markup, JSON scalars and padded or non-ASCII text: none is parsed.
_BODIES = [
    "plain words, not a document",
    '{"order": 17, "items": [',
    '<order id="17"><item sku="a"/></order>',
    "42",
    "null",
    "true",
    '"quoted"',
    "  padded on both sides  ",
    "naïve café – ✓",
    "line one\nline two\ttabbed",
]

_SOURCE = """
import json
import os

import boto3

_out = boto3.client("sqs")


def handler(event, context):
    for rec in event["Records"]:
        _out.send_message(
            QueueUrl=os.environ["OBSERVED_URL"],
            MessageBody=json.dumps({"id": rec["messageId"], "body": rec["body"],
                                    "kind": type(rec["body"]).__name__,
                                    "md5": rec["md5OfBody"]}),
        )
"""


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 3.0,
                    budget_s: float = 40.0) -> None:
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _queue(ctx, sqs, label: str, attributes: dict) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    url = sqs.create_queue(QueueName=name, Attributes=attributes,
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _execution_role(ctx, iam, source_arn: str, observed_arn: str) -> str:
    """A role Lambda assumes: poll the source queue and write to the observation queue only."""
    name = ctx.unique_name("sim2real-xsvc-nbrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": source_arn,
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                    "sqs:ChangeMessageVisibility"]},
        {"Effect": "Allow", "Resource": observed_arn, "Action": "sqs:SendMessage"}]}
    iam.put_role_policy(RoleName=name, PolicyName="queue-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="queue-access"), "NoSuchEntity"))
    return arn


def _function(ctx, lam, logs, role_arn: str, observed_url: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-nbfn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30,
                Environment={"Variables": {"OBSERVED_URL": observed_url}},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda; nothing to poll but the create.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _delete_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until a read no longer finds it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"mapping {uuid} still readable 120s after its delete")
        time.sleep(3)


def _mapping(ctx, lam, fn: str, source_arn: str, batch_size: int) -> str:
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(
                FunctionName=fn, EventSourceArn=source_arn, BatchSize=batch_size)["UUID"]
            break
        except ClientError as exc:
            # The execution role's queue permissions may not have propagated yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda u=uuid: _delete_mapping(lam, u))
    deadline = time.monotonic() + 180
    while True:
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state == "Enabled":
            return uuid
        if time.monotonic() > deadline:
            raise AssertionError(f"mapping never reached Enabled; last state {state!r}")
        time.sleep(3)



def _observed(sqs, url: str, want: int, budget_s: float = 180.0) -> dict:
    """messageId -> forwarded record, until ``want`` distinct ids have arrived."""
    seen: dict = {}
    deadline = time.monotonic() + budget_s
    while len(seen) < want:
        if time.monotonic() > deadline:
            raise AssertionError(f"only {len(seen)} of {want} records reached the function")
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in got.get("Messages", []):
            rec = json.loads(msg["Body"])
            seen[rec["id"]] = rec
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A message body need not be JSON: the record's body is the sent string byte for byte, even
    when the text parses as a JSON number, null or boolean, and md5OfBody is its MD5.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-sqs.html
    """
    sqs = ctx.client("sqs")
    lam = ctx.client("lambda")
    src_url, src_arn = _queue(ctx, sqs, "nbsrc", {"VisibilityTimeout": "120"})
    obs_url, obs_arn = _queue(ctx, sqs, "nbobs", {})
    role_arn = _execution_role(ctx, ctx.client("iam"), src_arn, obs_arn)
    fn = _function(ctx, lam, ctx.client("logs"), role_arn, obs_url)
    _mapping(ctx, lam, fn, src_arn, 10)

    sent = {}
    for body in _BODIES:
        resp = sqs.send_message(QueueUrl=src_url, MessageBody=body)
        expected_md5 = hashlib.md5(body.encode("utf-8")).hexdigest()
        assert resp["MD5OfMessageBody"] == expected_md5, (
            f"SendMessage reported MD5 {resp['MD5OfMessageBody']!r} for {body!r}, "
            f"expected {expected_md5!r}")
        sent[resp["MessageId"]] = body

    seen = _observed(sqs, obs_url, len(sent))
    assert set(seen) == set(sent), (
        f"records arrived for {len(set(seen) & set(sent))} of {len(sent)} sent messages, "
        f"plus {len(set(seen) - set(sent))} unexpected")
    for msg_id, body in sent.items():
        rec = seen[msg_id]
        assert rec["kind"] == "str", f"body {body!r} arrived as a {rec['kind']}, not a string"
        assert rec["body"] == body, f"body {body!r} arrived as {rec['body']!r}"
        expected_md5 = hashlib.md5(body.encode("utf-8")).hexdigest()
        assert rec["md5"] == expected_md5, (
            f"md5OfBody for {body!r} was {rec['md5']!r}, expected {expected_md5!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
