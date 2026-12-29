"""create-parallel-data-emits-active-state-change-event."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-parallel-data-emits-active-state-change-event"
GROUP = "eventing"
SERVICES = ["events", "translate"]

_PD_DETAIL_TYPE = "Translate Parallel Data State Change"
_PROBE_SOURCE = "sim2real.probe"
_PROBE_DETAIL_TYPE = "Rule Readiness Probe"
_IMPORT_BUDGET_S = 900
_EVENT_BUDGET_S = 300
_PAIRS = "en,es\nGood morning,Buenos d\u00edas\nThank you very much,Muchas gracias\nSee you tomorrow,Hasta ma\u00f1ana\n"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 90.0))


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-pdc-").lower()
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _queue(ctx, sqs) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-pdc-q-")[:80]
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"queue ARN {arn!r} is not the queue's own ARN form"
    )
    return url, arn


def _route(ctx, events, sqs, pattern: dict, queue_url: str, queue_arn: str) -> None:
    """A default-bus rule whose only target is the queue, which admits that rule alone."""
    rule = ctx.unique_name("sim2real-xsvc-pdc-rule-")[:64]
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(policy)})
    events.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["queue"]),
                             "ResourceNotFoundException"))


def _drain(sqs, url: str) -> list[dict]:
    got = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=10).get("Messages", []):
        got.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return got


def _await_live(ctx, events, sqs, url: str, detail: dict, seen: list[dict]) -> None:
    """Send probe events carrying ``detail`` through the rule until one reaches the queue."""
    token = ctx.unique_name("probe-")
    deadline = time.monotonic() + _cap(ctx, 180.0)
    next_send = 0.0
    while True:
        if time.monotonic() >= next_send:
            out = events.put_events(Entries=[{
                "Source": _PROBE_SOURCE, "DetailType": _PROBE_DETAIL_TYPE,
                "Detail": json.dumps({**detail, "probe": token}),
            }])
            assert out["FailedEntryCount"] == 0, f"probe event refused: {out['Entries']!r}"
            next_send = time.monotonic() + 10.0
        batch = _drain(sqs, url)
        seen.extend(batch)
        if any(e.get("detail", {}).get("probe") == token for e in batch):
            return
        assert time.monotonic() < deadline, "no probe event reached the queue through the rule"


def _delete_parallel_data(ctx, translate, name: str) -> None:
    """Delete, then wait until the resource no longer reads, so its bucket outlives it."""
    translate.delete_parallel_data(Name=name)
    deadline = time.monotonic() + 240.0
    while True:
        try:
            translate.get_parallel_data(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        assert time.monotonic() < deadline, f"parallel data {name!r} still reads after its delete"
        time.sleep(2)


def _settled(ctx, translate, name: str, field: str) -> dict:
    """Poll GetParallelData until ``field`` leaves the in-progress states."""
    deadline = time.monotonic() + _cap(ctx, _IMPORT_BUDGET_S)
    pause = 2.0
    while True:
        props = translate.get_parallel_data(Name=name)["ParallelDataProperties"]
        if props.get(field) in ("ACTIVE", "FAILED"):
            return props
        assert time.monotonic() < deadline, f"{field} still {props.get(field)!r} at its deadline"
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _create(ctx, translate, name: str, uri: str) -> None:
    translate.create_parallel_data(
        Name=name, ParallelDataConfig={"S3Uri": uri, "Format": "CSV"},
        ClientToken=ctx.unique_name("tok-")[:64],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_parallel_data(ctx, translate, name),
                             "ResourceNotFoundException"))


def _pd_events(seen: list[dict], name: str, operation: str) -> list[dict]:
    return [e for e in seen if e.get("source") == "aws.translate"
            and e.get("detail-type") == _PD_DETAIL_TYPE
            and e.get("detail", {}).get("name") == name
            and e.get("detail", {}).get("operation") == operation]


@tags("axis:happy-path", "cap:c3", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateParallelData sends a Parallel Data State Change event for the CreateParallelData operation
    naming the resource, its ARN and the ACTIVE status GetParallelData reports once the import is done.

    Reference: https://docs.aws.amazon.com/translate/latest/dg/monitoring-with-eventbridge.html
    """
    s3, sqs = ctx.client("s3"), ctx.client("sqs")
    events, translate = ctx.client("events"), ctx.client("translate")

    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="pairs/v1.csv", Body=_PAIRS.encode("utf-8"))
    name = ctx.unique_name("sim2real-xsvc-pdc-")

    url, arn = _queue(ctx, sqs)
    pattern = {"source": ["aws.translate", _PROBE_SOURCE],
               "detail-type": [_PD_DETAIL_TYPE, _PROBE_DETAIL_TYPE],
               "detail": {"name": [name]}}
    _route(ctx, events, sqs, pattern, url, arn)
    seen: list[dict] = []
    _await_live(ctx, events, sqs, url, {"name": name}, seen)

    _create(ctx, translate, name, f"s3://{bucket}/pairs/v1.csv")
    props = _settled(ctx, translate, name, "Status")
    assert props["Status"] == "ACTIVE", f"import ended {props['Status']!r}: {props.get('Message')!r}"
    own_arn = rf"arn:[^:]+:translate:{re.escape(ctx.region)}:{ctx.account}:parallel-data/{re.escape(name)}"
    assert re.fullmatch(own_arn, props["Arn"]), f"GetParallelData Arn {props['Arn']!r} is not the resource's ARN form"
    rows = len(_PAIRS.strip().splitlines()) - 1
    assert props["ImportedRecordCount"] == rows, (
        f"ImportedRecordCount {props['ImportedRecordCount']!r}, the file holds {rows} pairs"
    )

    deadline = time.monotonic() + _cap(ctx, _EVENT_BUDGET_S)
    while not _pd_events(seen, name, "CreateParallelData"):
        assert time.monotonic() < deadline, (
            f"no CreateParallelData event for the resource arrived; {len(seen)} other(s) did"
        )
        seen.extend(_drain(sqs, url))
    mine = _pd_events(seen, name, "CreateParallelData")
    statuses = {e["detail"].get("status") for e in mine}
    assert statuses == {"ACTIVE"}, f"create events carried status {sorted(map(str, statuses))!r}"
    event = mine[0]
    assert event["resources"] == [props["Arn"]], (
        f"event resources {event['resources']!r} are not the resource's own ARN"
    )
    assert event["account"] == ctx.account, "event account is not the resource's own account"
    assert event["region"] == ctx.region, f"event region was {event['region']!r}, not {ctx.region!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
