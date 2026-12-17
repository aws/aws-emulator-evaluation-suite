"""sqs-esm-null-filter-invokes-only-bodies-holding-json-null-and-deletes-the-rest."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-null-filter-invokes-only-bodies-holding-json-null-and-deletes-the-rest"
GROUP = "event-filtering"
SERVICES = ["lambda"]

_PATTERN = {"body": {"coupon": [None]}}

# mark -> the rest of the JSON body; only the marks in _ADMITTED carry "coupon": null.
_MESSAGES = {
    "keep-null": {"coupon": None},
    "keep-null-beside-other": {"coupon": None, "total": 7},
    "drop-absent": {"total": 7},
    "drop-empty-text": {"coupon": ""},
    "drop-null-word": {"coupon": "null"},
    "drop-zero": {"coupon": 0},
    "drop-false": {"coupon": False},
    "drop-nested-null": {"order": {"coupon": None}},
}
_ADMITTED = {"keep-null", "keep-null-beside-other"}

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")

_FORWARDER = """
import json
import os

import boto3

_sink = boto3.client("sqs")


def handler(event, context):
    for rec in event["Records"]:
        _sink.send_message(QueueUrl=os.environ["SEEN_QUEUE"], MessageBody=json.loads(rec["body"])["mark"])
    return {"forwarded": len(event["Records"])}
"""


def _teardown(undo, *not_found: str):
    """Run ``undo()``; the listed not-found codes mean already gone, any other failure raises."""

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
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise if not."""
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
                raise AssertionError(f"log group {name!r} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _wait_for(read, done, *, limit_s: float, about: str):
    """Read until ``done(value)``; raise naming ``about`` and the last value when time runs out."""
    give_up = time.monotonic() + limit_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= give_up:
            raise AssertionError(f"{about} did not hold within {limit_s}s; last read {value!r}")
        time.sleep(2)


def _past_iam_lag(call, attempts: int = 8):
    """Call through the window in which a fresh role is not yet usable by Lambda."""
    pause = 2.0
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or n == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _new_queue(ctx, sqs, label: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-nul-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _queue_load(sqs, url: str) -> tuple[int, int, int]:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
        "ApproximateNumberOfMessagesDelayed"])["Attributes"]
    return (int(attrs["ApproximateNumberOfMessages"]),
            int(attrs["ApproximateNumberOfMessagesNotVisible"]),
            int(attrs["ApproximateNumberOfMessagesDelayed"]))


def _drain(sqs, url: str) -> list[str]:
    """One receive from the sink queue; every message taken is deleted and its body returned."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [m["Body"] for m in got]


def _remove_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait for it to be gone, so its poller never outlives its role."""
    lam.delete_event_source_mapping(UUID=uuid)
    give_up = time.monotonic() + 120
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= give_up:
            raise AssertionError("event source mapping still readable 120 s after its delete")
        time.sleep(2)


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An SQS mapping filter [null] invokes the function only for JSON bodies whose field is JSON null;
    an absent field, "", "null", 0, false and a nested null never reach it and leave the queue.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-sqs-filtering.html
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    src_url, src_arn = _new_queue(ctx, sqs, "src")
    seen_url, seen_arn = _new_queue(ctx, sqs, "seen")

    role = ctx.unique_name("sim2real-nul-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": src_arn,
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
        {"Effect": "Allow", "Resource": seen_arn, "Action": "sqs:SendMessage"}]}
    iam.put_role_policy(RoleName=role, PolicyName="nul-queues", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="nul-queues"),
                             "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-nul-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("forward.py", _FORWARDER)
    _past_iam_lag(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="forward.handler", Role=role_arn,
        Code={"ZipFile": archive.getvalue()}, Timeout=15, MemorySize=128,
        Environment={"Variables": {"SEEN_QUEUE": seen_url}}, Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    _wait_for(lambda: lam.get_function_configuration(FunctionName=fn)["State"],
              lambda s: s == "Active", limit_s=120, about=f"function {fn} reaching Active")

    uuid = _past_iam_lag(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=src_arn, BatchSize=10,
        FilterCriteria={"Filters": [{"Pattern": json.dumps(_PATTERN)}]},
        Tags={"sim2real": CHECK}))["UUID"]
    ctx.on_cleanup(_teardown(lambda u=uuid: _remove_mapping(lam, u), "ResourceNotFoundException"))
    _wait_for(lambda: lam.get_event_source_mapping(UUID=uuid)["State"],
              lambda s: s == "Enabled", limit_s=180, about="the mapping reaching Enabled")
    kept = json.loads(lam.get_event_source_mapping(UUID=uuid)["FilterCriteria"]["Filters"][0]["Pattern"])
    assert kept == _PATTERN, f"the mapping holds pattern {kept!r}, expected {_PATTERN!r}"

    sent = sqs.send_message_batch(QueueUrl=src_url, Entries=[
        {"Id": mark, "MessageBody": json.dumps({"mark": mark, **rest})}
        for mark, rest in _MESSAGES.items()])
    assert not sent.get("Failed") and len(sent["Successful"]) == len(_MESSAGES), (
        f"the source queue did not take every message: {sent!r}")

    # A filtered-out message is deleted by the mapping and a matching one after its invoke returns,
    # so a source queue that reads empty three times in a row has had every message settled.
    seen: list[str] = []
    started = time.monotonic()
    first_all = None
    give_up = started + 240
    empty_reads = 0
    load = (-1, -1, -1)
    while empty_reads < 3:
        seen.extend(_drain(sqs, seen_url))
        if first_all is None and _ADMITTED <= set(seen):
            first_all = time.monotonic() - started
        load = _queue_load(sqs, src_url)
        empty_reads = empty_reads + 1 if load == (0, 0, 0) and first_all is not None else 0
        assert time.monotonic() < give_up, (
            f"after 240s the source queue load was {load!r} and the function had forwarded "
            f"{sorted(set(seen))!r}; expected {sorted(_ADMITTED)!r} and an empty queue")
    hold_until = time.monotonic() + max(10.0, 3 * first_all)
    while time.monotonic() < hold_until:
        seen.extend(_drain(sqs, seen_url))

    assert set(seen) == _ADMITTED, (
        f"the function was handed {sorted(seen)!r}; expected exactly {sorted(_ADMITTED)!r} "
        f"(extra: {sorted(set(seen) - _ADMITTED)!r}, missing: {sorted(_ADMITTED - set(seen))!r})")
    load = _queue_load(sqs, src_url)
    assert load == (0, 0, 0), f"messages the filter refused stayed on the source queue: {load!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
