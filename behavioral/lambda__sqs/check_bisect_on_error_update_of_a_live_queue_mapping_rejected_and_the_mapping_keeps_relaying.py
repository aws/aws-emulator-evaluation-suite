"""bisect-on-error-update-of-a-live-queue-mapping-rejected-and-the-mapping-keeps-relaying."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bisect-on-error-update-of-a-live-queue-mapping-rejected-and-the-mapping-keeps-relaying"
GROUP = "event-source-mapping-validation"
SERVICES = ["lambda", "sqs"]

_HANDLER = (
    "import os\n"
    "import boto3\n"
    "_sqs = boto3.client('sqs')\n"
    "def handler(event, context):\n"
    "    for record in event['Records']:\n"
    "        _sqs.send_message(QueueUrl=os.environ['RELAY_URL'], MessageBody=record['body'])\n"
    "    return len(event['Records'])\n"
)
_GONE_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def _wait_s(ctx, cap: float) -> float:
    """A wait bound inside what is left of the check's budget, keeping room for teardown."""
    left = ctx.time_left()
    return cap if left is None else max(15.0, min(cap, left - 90.0))


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _drop_log_group(logs, name: str, budget_s: float = 45.0) -> None:
    """Delete ``name`` until three reads in a row miss it; raise if it keeps reappearing."""
    deadline = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", _HANDLER)
    return buf.getvalue()


def _until(ctx, read, done, what: str, cap: float = 150.0):
    """Read until ``done(value)`` holds; raise naming the last value when the wait runs out."""
    deadline = time.monotonic() + _wait_s(ctx, cap)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(2)


def _once_role_usable(ctx, call, clue: str):
    """Repeat ``call`` while Lambda still refuses the new role with a message holding ``clue``."""
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or clue not in err.get("Message", ""):
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 12))
    raise AssertionError("role retry loop exited without an answer")


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refused call; an accepted call raises with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _mapping_ids(lam, fn: str) -> list[str]:
    found = []
    for page in lam.get_paginator("list_event_source_mappings").paginate(FunctionName=fn):
        found.extend(m["UUID"] for m in page["EventSourceMappings"])
    return found


def _remove_mapping(lam, mapping_id: str) -> None:
    """Delete the mapping and wait until a read answers not-found."""
    lam.delete_event_source_mapping(UUID=mapping_id)
    for _ in range(45):
        try:
            lam.get_event_source_mapping(UUID=mapping_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"mapping {mapping_id} still readable 90s after its delete")


def _relayed(sqs, url: str) -> list[str]:
    """Bodies received from ``url``; each is deleted so it cannot reappear in a later read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    bodies = []
    for msg in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        bodies.append(msg["Body"])
    return bodies


def _depth(sqs, url: str) -> tuple[str, str]:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Turning on BisectBatchOnFunctionError, a stream-only setting, on a live queue mapping is
    refused: the mapping keeps its settings and goes on relaying each new message's body.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-parameters.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")

    source_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-bise-src-"),
                                  tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=source_url: sqs.delete_queue(QueueUrl=u), _GONE_QUEUE))
    relay_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-bise-out-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=relay_url: sqs.delete_queue(QueueUrl=u), _GONE_QUEUE))
    arn_of = {u: sqs.get_queue_attributes(QueueUrl=u, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"] for u in (source_url, relay_url)}

    role = ctx.unique_name("sim2real-xsvc-bise-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": arn_of[source_url],
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                    "sqs:ChangeMessageVisibility"]},
        {"Effect": "Allow", "Resource": arn_of[relay_url], "Action": "sqs:SendMessage"}]}
    iam.put_role_policy(RoleName=role, PolicyName="relay", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="relay"), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-bise-fn-")
    ctx.on_cleanup(lambda f=fn: _drop_log_group(logs, f"/aws/lambda/{f}"))
    _once_role_usable(ctx, lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="relay.handler",
        Code={"ZipFile": _zip()}, Timeout=10, Tags={"sim2real": CHECK},
        Environment={"Variables": {"RELAY_URL": relay_url}},
    ), "cannot be assumed")
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    state = _until(ctx, lambda: lam.get_function_configuration(FunctionName=fn)["State"],
                   lambda s: s in ("Active", "Failed"), f"function {fn}")
    assert state == "Active", f"the relay function ended in state {state!r}, expected 'Active'"

    created = _once_role_usable(ctx, lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=arn_of[source_url], BatchSize=1,
    ), "permissions")
    mapping_id = created["UUID"]
    ctx.on_cleanup(_teardown(lambda m=mapping_id: _remove_mapping(lam, m),
                             "ResourceNotFoundException"))
    live = _until(ctx, lambda: lam.get_event_source_mapping(UUID=mapping_id),
                  lambda m: m["State"] in ("Enabled", "Disabled"), f"mapping {mapping_id}")
    assert live["State"] == "Enabled", f"the plain mapping reads state {live['State']!r}"
    assert "BisectBatchOnFunctionError" not in live, (
        f"the new queue mapping reads BisectBatchOnFunctionError "
        f"{live.get('BisectBatchOnFunctionError')!r}")

    first = f"before-{uuid.uuid4()}"
    sqs.send_message(QueueUrl=source_url, MessageBody=first)
    seen: list[str] = []
    _until(ctx, lambda: seen.extend(_relayed(sqs, relay_url)) or first in seen, lambda ok: ok,
           "the first relayed body", cap=180.0)
    # Delivery is at least once, so a repeat of the same body is allowed.
    assert set(seen) == {first}, f"the relay queue received {seen!r}, expected only [{first!r}]"

    got = _refusal(lambda: lam.update_event_source_mapping(
        UUID=mapping_id, BisectBatchOnFunctionError=True))
    want = ("InvalidParameterValueException",
            "Unsupported BisectBatchOnFunctionError parameter for given event source mapping type.")
    assert got == want, f"enabling bisect on a queue mapping was answered {got!r}, want {want!r}"
    after = lam.get_event_source_mapping(UUID=mapping_id)
    kept = (after["State"], after["BatchSize"], after.get("BisectBatchOnFunctionError"))
    assert kept == ("Enabled", 1, None), (
        f"after the refused update the mapping reads state/batch/bisect {kept!r}, "
        f"expected ('Enabled', 1, None)")
    assert _mapping_ids(lam, fn) == [mapping_id], (
        f"the function's mappings read {_mapping_ids(lam, fn)!r}, expected only the live one")

    second = f"after-{uuid.uuid4()}"
    sqs.send_message(QueueUrl=source_url, MessageBody=second)
    later: list[str] = []
    _until(ctx, lambda: later.extend(_relayed(sqs, relay_url)) or second in later, lambda ok: ok,
           "the second relayed body", cap=180.0)
    # Delivery is at least once, so a late repeat of the first body is allowed beside the second.
    assert set(later) <= {first, second}, (
        f"after the refusal the relay received {later!r}, want only {second!r} (and {first!r})")
    drained = _until(ctx, lambda: _depth(sqs, source_url), lambda d: d == ("0", "0"),
                     "the source queue depth")
    assert drained == ("0", "0"), f"the source queue still holds {drained!r} messages"

    _remove_mapping(lam, mapping_id)
    gone = _refusal(lambda: lam.get_event_source_mapping(UUID=mapping_id))
    absent = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert gone == absent, f"reading the deleted mapping was answered {gone!r}, want {absent!r}"
    dead = _refusal(lambda: lam.update_event_source_mapping(UUID=mapping_id, BatchSize=1))
    assert dead == absent, f"updating the deleted mapping was answered {dead!r}, want {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
