"""sqs-esm-fifo-group-invocations-never-interleave."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-esm-fifo-group-invocations-never-interleave"
GROUP = "event-source-mapping"
SERVICES = ["lambda", "sqs"]

# Each invocation reports "begin" and "finish" to a FIFO queue in the same message group, so the
# output's per-group order is the order those moments happened in.
_HANDLER = """
import json, os, time
import boto3

_sqs = boto3.client("sqs")


def _report(group, phase, seq, request_id):
    body = json.dumps({"phase": phase, "seq": seq, "invocation": request_id})
    _sqs.send_message(QueueUrl=os.environ["REPORT_URL"], MessageBody=body,
                      MessageGroupId=group, MessageDeduplicationId=f"{request_id}-{phase}")


def handler(event, context):
    for record in event["Records"]:
        group = record["attributes"]["MessageGroupId"]
        seq = json.loads(record["body"])["seq"]
        _report(group, "begin", seq, context.aws_request_id)
        time.sleep(3)
        _report(group, "finish", seq, context.aws_request_id)
    return {"handled": len(event["Records"])}
"""
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_GROUPS = ("tenant-a", "tenant-b")
_PER_GROUP = 3


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _fifo_queue(ctx, sqs, prefix: str) -> tuple[str, str]:
    name = ctx.unique_name(prefix) + ".fifo"
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true", "VisibilityTimeout": "60"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _delete_mapping(lam, uuid: str) -> None:
    lam.delete_event_source_mapping(UUID=uuid)
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("event source mapping still present 40s after its delete")


def _drain_reports(sqs, url: str, want: int, budget_s: float) -> dict[str, list[dict]]:
    """Reports per message group in FIFO order, until every group holds ``want`` and an even count."""
    by_group: dict[str, list[dict]] = {}
    seen_ids: set[str] = set()
    deadline = time.monotonic() + budget_s
    while not (sorted(by_group) == sorted(_GROUPS)
               and all(len(v) >= want and len(v) % 2 == 0 for v in by_group.values())):
        if time.monotonic() > deadline:
            raise AssertionError(f"only {by_group!r} reports arrived in {budget_s}s, wanted {want}")
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10,
            AttributeNames=["MessageGroupId"],
        ).get("Messages", [])
        for m in got:
            if m["MessageId"] not in seen_ids:
                seen_ids.add(m["MessageId"])
                by_group.setdefault(m["Attributes"]["MessageGroupId"], []).append(json.loads(m["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return by_group


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A FIFO queue mapped to a function hands one message group to one invocation at a time:
    each invocation of a group finishes before the next of that group begins, in send order.
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    source_url, source_arn = _fifo_queue(ctx, sqs, "sim2real-xsvc-grp-in-")
    report_url, report_arn = _fifo_queue(ctx, sqs, "sim2real-xsvc-grp-out-")

    role_name = ctx.unique_name("sim2real-xsvc-grp-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="fifo-flow", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": source_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": report_arn},
            {"Effect": "Allow", "Resource": "*",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="fifo-flow"), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-grp-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip_source()}, Timeout=30, Tags={"sim2real": CHECK},
                Environment={"Variables": {"REPORT_URL": report_url}},
            )
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in msg:
                raise
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("the execution role never became assumable by Lambda")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    uuid = None
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(
                EventSourceArn=source_arn, FunctionName=fn, BatchSize=1)["UUID"]
            break
        except ClientError as exc:
            # The role's queue permissions may not have propagated yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            time.sleep(min(2 ** attempt, 15))
    assert uuid is not None, "the mapping was refused although the role grants the queue actions"
    ctx.on_cleanup(_teardown(lambda u=uuid: _delete_mapping(lam, u), "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    state = None
    while time.monotonic() < deadline:
        state = lam.get_event_source_mapping(UUID=uuid)["State"]
        if state == "Enabled":
            break
        time.sleep(3)
    assert state == "Enabled", f"mapping state stayed {state!r}, expected 'Enabled'"

    for seq in range(1, _PER_GROUP + 1):
        for group in _GROUPS:
            sqs.send_message(QueueUrl=source_url, MessageBody=json.dumps({"seq": seq}),
                             MessageGroupId=group, MessageDeduplicationId=f"{group}-{seq}")

    reports = _drain_reports(sqs, report_url, 2 * _PER_GROUP, 240)
    assert sorted(reports) == sorted(_GROUPS), f"reports arrived for groups {sorted(reports)!r}"
    for group, events in reports.items():
        phases = [e["phase"] for e in events]
        assert phases == ["begin", "finish"] * (len(events) // 2), (
            f"group {group!r} invocations interleaved: phases {phases!r}")
        pairs = [(events[i], events[i + 1]) for i in range(0, len(events), 2)]
        for begin, finish in pairs:
            assert begin["invocation"] == finish["invocation"], (
                f"group {group!r}: seq {begin['seq']} began in one invocation and "
                f"another finished it ({finish['seq']})")
        order = [b["seq"] for b, _ in pairs]
        assert sorted(set(order)) == list(range(1, _PER_GROUP + 1)), (
            f"group {group!r} processed seqs {order!r}, expected each of 1..{_PER_GROUP}")
        first_seen = list(dict.fromkeys(order))
        assert first_seen == list(range(1, _PER_GROUP + 1)), (
            f"group {group!r} began its messages in order {first_seen!r}, not send order")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
