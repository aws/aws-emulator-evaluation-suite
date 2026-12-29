"""s3-object-created-event-reaches-the-rule-queue-with-the-key-size-and-etag."""

from __future__ import annotations

import contextlib
import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-object-created-event-reaches-the-rule-queue-with-the-key-size-and-etag"
GROUP = "s3-default-bus-delivery"
SERVICES = ["events", "s3"]
#: The beats, in order; a failure names the one it stopped in.
PHASES = ("wire", "trigger", "far_end")

SOURCE = "aws.s3"
DETAIL_TYPE = "Object Created"
#: PutObject is cheap and repeatable: a new key per attempt covers a rule not yet in effect.
ATTEMPTS = 3
POLL_S = 60


def _empty_and_delete(s3, bucket):
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _service(ctx):
    """A bucket whose notification configuration sends its events to EventBridge."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ebs3-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"EventBridgeConfiguration": {}}
    )
    return {"bucket": bucket, "puts": {}}


def _pattern(svc):
    return {"source": [SOURCE], "detail-type": [DETAIL_TYPE], "detail": {"bucket": {"name": [svc["bucket"]]}}}


def _trigger(ctx, svc, attempt):
    s3 = ctx.client("s3")
    key = f"{svc['bucket']}/object-{attempt}.txt"
    body = f"{svc['bucket']} attempt {attempt}".encode()
    etag = s3.put_object(Bucket=svc["bucket"], Key=key, Body=body)["ETag"].strip('"')
    assert etag == hashlib.md5(body).hexdigest(), f"PutObject ETag was {etag!r}"  # noqa: S324
    svc["puts"][key] = (len(body), etag)


def _mine(svc, event):
    return event.get("detail", {}).get("object", {}).get("key") in svc["puts"]


def _resources(ctx, svc):
    return [f"arn:{svc['partition']}:s3:::{svc['bucket']}"]


def _assert_detail(ctx, svc, event):
    d = event["detail"]
    key = d["object"]["key"]
    size, etag = svc["puts"][key]
    assert d.get("version") == "0", f"detail.version was {d.get('version')!r}"
    assert d.get("bucket") == {"name": svc["bucket"]}, f"detail.bucket was {d.get('bucket')!r}"
    obj = {k: v for k, v in d["object"].items() if k != "sequencer"}
    assert obj == {"key": key, "size": size, "etag": etag}, f"detail.object was {d['object']!r}"
    assert isinstance(d["object"].get("sequencer"), str), "detail.object has no sequencer"
    assert d.get("reason") == "PutObject", f"detail.reason was {d.get('reason')!r}"
    assert d.get("requester") == ctx.account, "detail.requester was not the caller's account"
    for field in ("request-id", "source-ip-address"):
        assert isinstance(d.get(field), str) and d[field], f"detail.{field} was {d.get(field)!r}"


_TAG = {"Key": "sim2real", "Value": CHECK}
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _budget(ctx, want_s, reserve_s=45.0):
    """``want_s``, cut to end ``reserve_s`` before the runner stops this check or teardown."""
    left = ctx.time_left()
    return want_s if left is None else max(0.0, min(want_s, left - reserve_s))


def _poll(ctx, read, done, budget_s, what, interval_s=2.0):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    budget = _budget(ctx, budget_s)
    deadline = time.monotonic() + budget
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget:.0f}s")
        time.sleep(interval_s)
        value = read()
    return value


class _PhaseError(Exception):
    """A non-assertion failure inside a phase, re-raised with the phase's name."""


class _Journal:
    """Phase attribution for an engine that records one verdict per check (rides in the message)."""

    def __init__(self, phases):
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur, tag = name, f"[phase {i}/{len(self.phases)} {name}]"
        print(f"  {tag}", flush=True)  # noqa: T201
        try:
            yield
        except AssertionError as exc:
            self.log.append((name, "MISMATCH", time.monotonic() - t0))
            raise AssertionError(f"{tag} {exc}") from exc
        except Exception as exc:
            self.log.append((name, "ERROR", time.monotonic() - t0))
            raise _PhaseError(f"{tag} {type(exc).__name__}: {exc}") from exc
        self.log.append((name, "PASS", time.monotonic() - t0))

    def dump(self):
        line = " ".join(f"{n}={v}/{s:.0f}s" for n, v, s in self.log)
        print(f"  [phases] {line}", flush=True)  # noqa: T201
        if len(self.log) < len(self.phases):
            depth = f"{len(self.log)}/{len(self.phases)} (stopped in {self.cur!r})"
            print(f"  [phases] DEPTH_REACHED={depth}", flush=True)  # noqa: T201


def _gone(fn, *codes):
    """A teardown running ``fn()`` that treats only the resource's own not-found codes as done."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _queue(ctx, sqs, name):
    """(url, arn) of a new standard queue, deleted at teardown."""
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    return url, arn


def _queue_policy(ctx, sqs, url, statement):
    """Set the queue's policy to one statement; teardown removes it before the queue goes."""
    policy = {"Version": "2012-10-17", "Statement": [statement]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    ctx.on_cleanup(
        _gone(
            lambda: sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": ""}),
            *_QUEUE_GONE,
        )
    )


def _events_may_send(queue_arn, rule_arn):
    return {
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
    }


def _drain(ctx, url, seen):
    """Move every message now on the queue into ``seen`` as (event, attributes), by message id."""
    sqs = ctx.client("sqs")
    while True:
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1, MessageAttributeNames=["All"]
        ).get("Messages", [])
        if not msgs:
            return
        for m in msgs:
            attrs = {k: v.get("StringValue") for k, v in (m.get("MessageAttributes") or {}).items()}
            seen[m["MessageId"]] = (json.loads(m["Body"]), attrs)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])


def _wire(ctx, svc):
    """A default-bus rule for ``_pattern(svc)`` whose one target is a new queue that admits it."""
    sqs = ctx.client("sqs")
    events = ctx.client("events")
    base = ctx.unique_name("sim2real-eb-")
    url, arn = _queue(ctx, sqs, base)
    partition = svc["partition"] = arn.split(":")[1]
    rule = base + "-rule"
    rule_arn = f"arn:{partition}:events:{ctx.region}:{ctx.account}:rule/{rule}"
    _queue_policy(ctx, sqs, url, _events_may_send(arn, rule_arn))
    got = events.put_rule(Name=rule, EventPattern=json.dumps(_pattern(svc)), Tags=[_TAG])["RuleArn"]
    ctx.on_cleanup(_gone(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    assert got == rule_arn, f"PutRule returned {got!r}, expected {rule_arn!r}"
    put = events.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": arn}])
    ctx.on_cleanup(
        _gone(lambda: events.remove_targets(Rule=rule, Ids=["queue"]), "ResourceNotFoundException")
    )
    assert put["FailedEntryCount"] == 0, f"the queue target was refused: {put['FailedEntries']!r}"
    return {"url": url, "arn": arn, "rule_arn": rule_arn}


def _deliver(ctx, svc, wire, url):
    """Fire the trigger (again, up to ATTEMPTS times) until an event ``_mine`` accepts reaches
    ``url``; return (event, message attributes, seconds from the last trigger to its receipt).
    """
    seen = {}
    for attempt in range(ATTEMPTS):
        fired = time.monotonic()
        _trigger(ctx, svc, attempt)
        deadline = fired + _budget(ctx, POLL_S)
        while True:
            _drain(ctx, url, seen)
            hits = [(e, a) for e, a in seen.values() if _mine(svc, e)]
            if hits:
                event, attrs = hits[0]
                latency = time.monotonic() - fired
                print(f"  [latency] {latency:.1f}s attempt={attempt + 1}", flush=True)  # noqa: T201
                print(f"  [event] {json.dumps(event, sort_keys=True)}", flush=True)  # noqa: T201
                print(f"  [attributes] {json.dumps(attrs, sort_keys=True)}", flush=True)  # noqa: T201
                return event, attrs, latency
            if time.monotonic() > deadline:
                break
            time.sleep(1)
    got = sorted({(e.get("source"), e.get("detail-type")) for e, _ in seen.values()})
    last = json.dumps([e.get("detail") for e, _ in seen.values()][-1:])[:400]
    raise AssertionError(
        f"no {DETAIL_TYPE!r} event for this run reached the queue after {ATTEMPTS} trigger(s); "
        f"it held {len(seen)} message(s) of {got!r}, the last with detail {last}"
    )


def _assert_envelope(ctx, svc, event):
    """The envelope every AWS service event carries, for this run's source and detail type."""
    assert event.get("source") == SOURCE, f"source was {event.get('source')!r}"
    assert event.get("detail-type") == DETAIL_TYPE, f"detail-type was {event.get('detail-type')!r}"
    assert event.get("version") == "0", f"version was {event.get('version')!r}"
    assert event.get("account") == ctx.account, "account was not the caller's account"
    assert event.get("region") == ctx.region, f"region was {event.get('region')!r}"
    assert isinstance(event.get("id"), str) and event["id"], f"id was {event.get('id')!r}"
    assert isinstance(event.get("time"), str) and event["time"].endswith("Z"), (
        f"time was {event.get('time')!r}"
    )
    want = _resources(ctx, svc)
    if want is not None:
        assert event.get("resources") == want, (
            f"resources were {event.get('resources')!r}, expected {want!r}"
        )


@tags("axis:happy-path", "cap:c1", "concern:e2e", "concern:eventing", "dp:api", "edge:s3>events:deliver", "plane:data")
def run(ctx) -> None:
    """A PutObject into a bucket whose notification configuration turns on EventBridge puts an
    Object Created event on the default bus; the rule's queue receives it with the bucket,
    key, size, ETag, reason PutObject and the requester's account.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ev-events.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html
    """
    j = _Journal(PHASES)
    try:
        with j.phase("wire"):
            svc = _service(ctx)
            wire = _wire(ctx, svc)
        with j.phase("trigger"):
            event, _, _ = _deliver(ctx, svc, wire, wire["url"])
        with j.phase("far_end"):
            _assert_envelope(ctx, svc, event)
            _assert_detail(ctx, svc, event)
    finally:
        j.dump()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
