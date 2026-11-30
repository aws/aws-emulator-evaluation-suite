"""sqs-esm-equals-ignore-case-filter-passes-any-casing-and-deletes-the-rest."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-equals-ignore-case-filter-passes-any-casing-and-deletes-the-rest"
GROUP = "event-filtering"
SERVICES = ["lambda", "sqs"]

_FN_TIMEOUT_S = 10

_RELAY = """\
import os
import boto3

_sqs = boto3.client("sqs")


def handler(event, context):
    for rec in event["Records"]:
        _sqs.send_message(QueueUrl=os.environ["RELAY_TO"], MessageBody=rec["body"])
    return {"relayed": len(event["Records"])}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    """``cap_s``, shortened to what the runner still allows minus a margin for the asserts."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 20.0))


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _zip_source(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        entry = zipfile.ZipInfo("relay.py", date_time=(2024, 1, 1, 0, 0, 0))
        entry.external_attr = 0o644 << 16
        zf.writestr(entry, source)
    return buf.getvalue()


def _queue(ctx, sqs, stem: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")[:80]
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"VisibilityTimeout": str(_FN_TIMEOUT_S)},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _execution_role(ctx, source_arn: str, sink_arn: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-eic-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": source_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                        "sqs:ChangeMessageVisibility"]},
            {"Effect": "Allow", "Resource": sink_arn, "Action": "sqs:SendMessage"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="queue-relay", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="queue-relay"), "NoSuchEntity"))
    return arn


def _function(ctx, lam, role_arn: str, sink_url: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-eic-")[:64]
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="relay.handler",
                Role=role_arn, Code={"ZipFile": _zip_source(_RELAY)},
                Timeout=_FN_TIMEOUT_S, MemorySize=128,
                Environment={"Variables": {"RELAY_TO": sink_url}},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Lambda yet.
            if _code(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _mapping_state(lam, uuid: str) -> str:
    return lam.get_event_source_mapping(UUID=uuid)["State"]


def _wait_state(ctx, lam, uuid: str, want: str, cap_s: float) -> None:
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    while True:
        state = _mapping_state(lam, uuid)
        if state == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"mapping state stayed {state!r}, never reached {want!r}")
        time.sleep(2)


def _delete_mapping(ctx, lam, uuid: str) -> None:
    """Delete the mapping and wait until reading it answers not-found."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if _code(exc) != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _budget_s(ctx, 120.0)
    while True:
        try:
            _mapping_state(lam, uuid)
        except ClientError as exc:
            if _code(exc) == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted mapping was still readable after the wait")
        time.sleep(2)


def _drain(sqs, url: str, wait_s: int) -> list[dict]:
    """One long-poll receive on the sink; every returned body is parsed and deleted."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=wait_s)
    out = []
    for msg in got.get("Messages", []):
        out.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An SQS mapping filter using equals-ignore-case passes a body field in any casing to the
    function, never a near-miss value, a missing field or a non-JSON body, and Lambda deletes
    the filtered-out messages from the queue instead of leaving them to be received again.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-sqs-filtering.html
    """
    sqs = ctx.client("sqs")
    lam = ctx.client("lambda")

    source_url, source_arn = _queue(ctx, sqs, "eic-src")
    sink_url, sink_arn = _queue(ctx, sqs, "eic-sink")
    role_arn = _execution_role(ctx, source_arn, sink_arn)
    fn = _function(ctx, lam, role_arn, sink_url)

    pattern = {"body": {"colour": [{"equals-ignore-case": "Indigo"}]}}
    uuid = None
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(
                EventSourceArn=source_arn, FunctionName=fn, BatchSize=10, Enabled=True,
                FilterCriteria={"Filters": [{"Pattern": json.dumps(pattern)}]},
            )["UUID"]
            break
        except ClientError as exc:
            # The execution role's queue grants may still be propagating.
            if _code(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda u=uuid: _delete_mapping(ctx, lam, u))
    _wait_state(ctx, lam, uuid, "Enabled", 120.0)

    stored = lam.get_event_source_mapping(UUID=uuid)["FilterCriteria"]["Filters"]
    assert [json.loads(f["Pattern"]) for f in stored] == [pattern], (
        f"the mapping stored filters {stored!r}, not the one pattern sent"
    )

    passing = {"lower": "indigo", "upper": "INDIGO", "mixed": "iNdIgO", "exact": "Indigo"}
    failing = {"longer": "Indigos", "shorter": "Indig", "other": "violet", "spaced": "indigo "}
    sent = 0
    for label, value in {**passing, **failing}.items():
        sqs.send_message(QueueUrl=source_url, MessageBody=json.dumps({"label": label, "colour": value}))
        sent += 1
    sqs.send_message(QueueUrl=source_url, MessageBody=json.dumps({"label": "absent", "hue": "indigo"}))
    sqs.send_message(QueueUrl=source_url, MessageBody="indigo")
    sent += 2

    relayed: list[dict] = []
    started = time.monotonic()
    deadline = started + _budget_s(ctx, 150.0)
    while {r["label"] for r in relayed} < set(passing):
        if time.monotonic() > deadline:
            raise AssertionError(
                f"only {sorted(r['label'] for r in relayed)!r} reached the function's relay; "
                f"expected every casing of {sorted(passing)!r}"
            )
        relayed.extend(_drain(sqs, sink_url, 5))
    latency = time.monotonic() - started

    window = max(10.0, 3 * latency)
    hold_until = time.monotonic() + window
    while time.monotonic() < hold_until:
        relayed.extend(_drain(sqs, sink_url, 2))
    labels = sorted(r["label"] for r in relayed)
    assert labels == sorted(passing), (
        f"the function saw labels {labels!r}; expected exactly {sorted(passing)!r} once each"
    )
    for rec in relayed:
        assert rec["colour"] == passing[rec["label"]], (
            f"record {rec['label']!r} reached the function as {rec['colour']!r}, "
            f"not the value sent, {passing[rec['label']]!r}"
        )

    deadline = time.monotonic() + _budget_s(ctx, 90.0)
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    while True:
        counts = sqs.get_queue_attributes(QueueUrl=source_url, AttributeNames=names)["Attributes"]
        if all(counts[n] == "0" for n in names):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the source queue still held messages after all {sent} were sent: {counts!r}"
            )
        time.sleep(2)

    lam.update_event_source_mapping(UUID=uuid, Enabled=False)
    _wait_state(ctx, lam, uuid, "Disabled", 120.0)
    # Outlast the visibility timeout, so a filtered message left on the queue would reappear.
    leftover: list[str] = []
    hold_until = time.monotonic() + _FN_TIMEOUT_S + 6
    while time.monotonic() < hold_until:
        got = sqs.receive_message(QueueUrl=source_url, MaxNumberOfMessages=10, WaitTimeSeconds=4)
        leftover.extend(m["Body"] for m in got.get("Messages", []))
    assert leftover == [], (
        f"{len(leftover)} filtered-out message(s) were left on the source queue: {leftover!r}"
    )

    _delete_mapping(ctx, lam, uuid)
    try:
        lam.update_event_source_mapping(UUID=uuid, Enabled=True)
    except ClientError as exc:
        err = (_code(exc), exc.response["Error"]["Message"])
    else:
        raise AssertionError("re-enabling the deleted mapping succeeded")
    want = ("ResourceNotFoundException", "The resource you requested does not exist.")
    assert err == want, f"re-enabling the deleted mapping answered {err!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
