"""put-object-retention-reaches-eventbridge-as-object-retention-updated."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "put-object-retention-reaches-eventbridge-as-object-retention-updated"
GROUP = "eventing"
SERVICES = ["events", "s3", "sqs"]

_DELIVERY_BUDGET_S = 300.0
_WARMUP_BUDGET_S = 120.0
_WARMUP_ROUND_S = 15.0
_KEY = "records/contract.pdf"

def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _receive(sqs, url: str, wait_s: int = 10) -> list[dict]:
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=wait_s)
    msgs = resp.get("Messages", [])
    if msgs:
        sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": f"d{i}", "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)])
    return [json.loads(m["Body"]) for m in msgs]


def _wire(ctx, bucket: str) -> str:
    """A queue receiving every default-bus aws.s3 event for ``bucket``; returns its URL."""
    ev = ctx.client("events")
    sqs = ctx.client("sqs")
    account = ctx.client("sts").get_caller_identity()["Account"]
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-s3eb-"))["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnLike": {
                           "aws:SourceArn": f"arn:aws:events:{ctx.region}:{account}:rule/*"}}}],
    })})
    rule = ctx.unique_name("sim2real-behav-s3eb-")
    ev.put_rule(Name=rule, State="ENABLED", EventPattern=json.dumps({
        "source": ["aws.s3"], "detail": {"bucket": {"name": [bucket]}}}))
    ctx.on_cleanup(lambda: ev.delete_rule(Name=rule))
    resp = ev.put_targets(Rule=rule, Targets=[{"Id": "q", "Arn": arn}])
    ctx.on_cleanup(lambda: ev.remove_targets(Rule=rule, Ids=["q"]))
    assert resp["FailedEntryCount"] == 0, f"put_targets failed: {resp.get('FailedEntries')!r}"
    return url


def _collect_until(sqs, url: str, key: str, done, budget_s: float) -> list[dict]:
    """Envelopes naming ``key`` until ``done(envelopes)`` holds or ``budget_s`` runs out."""
    got: list[dict] = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline and not done(got):
        wait_s = int(min(10.0, max(0.0, deadline - time.monotonic())))
        got += [e for e in _receive(sqs, url, wait_s) if e["detail"]["object"]["key"] == key]
    return got


def _prove_route_live(s3, sqs, url: str, bucket: str, budget_s: float) -> None:
    """A rule just attached, and a queue policy just set, are eventually consistent: an object
    created before either has propagated never reaches the queue. Puts disposable objects on
    throwaway keys until one's "Object Created" envelope turns up, so the measured action below
    runs only once the route is actually live."""
    deadline = time.monotonic() + budget_s
    attempt = 0
    while time.monotonic() < deadline:
        probe_key = f"route-check/{attempt}"
        attempt += 1
        s3.put_object(Bucket=bucket, Key=probe_key, Body=b"route-check")
        round_deadline = min(deadline, time.monotonic() + _WARMUP_ROUND_S)
        while time.monotonic() < round_deadline:
            hits = [e for e in _receive(sqs, url) if e.get("detail-type") == "Object Created"
                    and e.get("detail", {}).get("object", {}).get("key") == probe_key]
            if hits:
                return
    raise AssertionError(
        f"no warm-up Object Created reached the queue within {budget_s:.0f}s of attaching the rule")


def _empty_versions_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"],
                             BypassGovernanceRetention=True)
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c4", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutObjectRetention on an Object Lock bucket reaches EventBridge as "Object Retention
    Updated" whose object-retention-event-data names the new mode, after the object's own
    "Object Created".

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ev-events.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ev-mapping-troubleshooting.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    bucket = ctx.unique_name("sim2real-behav-s3ret-")
    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_versions_and_delete(s3, bucket))
    url = _wire(ctx, bucket)
    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"EventBridgeConfiguration": {}})
    ctx.on_cleanup(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={}))
    _prove_route_live(s3, sqs, url, bucket, _WARMUP_BUDGET_S)

    version = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"signed")["VersionId"]
    until = (datetime.now(timezone.utc) + timedelta(days=1)).replace(microsecond=0)
    s3.put_object_retention(Bucket=bucket, Key=_KEY, VersionId=version,
                            Retention={"Mode": "GOVERNANCE", "RetainUntilDate": until})
    got = s3.get_object_retention(Bucket=bucket, Key=_KEY, VersionId=version)["Retention"]
    assert got["Mode"] == "GOVERNANCE", f"GetObjectRetention read back {got!r}"

    budget_s = _budget_s(ctx, _DELIVERY_BUDGET_S)
    envelopes = _collect_until(
        sqs, url, _KEY,
        lambda seen: any(e["detail-type"] == "Object Created" for e in seen)
        and any(e["detail-type"] == "Object Retention Updated" for e in seen),
        budget_s)
    types = [e["detail-type"] for e in envelopes]
    assert "Object Created" in types, f"no Object Created arrived for the locked object; saw {types!r}"
    updated = [e for e in envelopes if e["detail-type"] == "Object Retention Updated"]
    assert updated, f"no Object Retention Updated arrived within {budget_s:.0f}s; saw {types!r}"
    data = updated[0]["detail"].get("object-retention-event-data", {})
    assert data.get("mode") == "GOVERNANCE", f"object-retention-event-data was {data!r}"
    assert updated[0]["detail"]["object"].get("version-id") == version, (
        f"the event names version {updated[0]['detail']['object'].get('version-id')!r}, expected {version!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
