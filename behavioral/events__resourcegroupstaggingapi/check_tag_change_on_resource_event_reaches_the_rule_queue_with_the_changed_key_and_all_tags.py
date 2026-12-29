"""tag-change-on-resource-event-reaches-the-rule-queue-with-the-changed-key-and-all-tags."""

from __future__ import annotations

import contextlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-change-on-resource-event-reaches-the-rule-queue-with-the-changed-key-and-all-tags"
GROUP = "tag-default-bus-delivery"
SERVICES = ["events", "resourcegroupstaggingapi"]
#: The beats, in order; a failure names the one it stopped in.
PHASES = ("wire", "trigger", "far_end")

SOURCE = "aws.tag"
DETAIL_TYPE = "Tag Change on Resource"
#: TagResources with a new key is cheap and repeatable: another key covers a rule not yet in effect.
ATTEMPTS = 3
POLL_S = 60
#: The tag whose value is this run's token; the rule matches it in the event's ``tags``.
RUN_KEY = "sim2real-run"


def _service(ctx):
    """An empty security group in the run's network, tagged with this run's token."""
    ec2 = ctx.client("ec2")
    token = ctx.unique_name("sim2real-ebtag-")
    net = ctx.network()
    made = {}
    ctx.on_cleanup(_gone(lambda: made and ec2.delete_security_group(GroupId=made["id"]),
                         "InvalidGroup.NotFound"))
    made["id"] = ec2.create_security_group(
        GroupName=token,
        Description="tag change probe; no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [
            _TAG, {"Key": RUN_KEY, "Value": token}]}],
    )["GroupId"]
    return {"token": token, "group": made["id"], "added": []}


def _arn(ctx, svc):
    return f"arn:{svc['partition']}:ec2:{ctx.region}:{ctx.account}:security-group/{svc['group']}"


def _pattern(svc):
    return {"source": [SOURCE], "detail-type": [DETAIL_TYPE],
            "detail": {"tags": {RUN_KEY: [svc["token"]]}}}


def _trigger(ctx, svc, attempt):
    tagging = ctx.client("resourcegroupstaggingapi")
    key = f"probe-{attempt}"
    failed = tagging.tag_resources(ResourceARNList=[_arn(ctx, svc)], Tags={key: f"v{attempt}"})[
        "FailedResourcesMap"]
    assert not failed, f"TagResources failed: {failed!r}"
    svc["added"].append(key)


def _mine(svc, event):
    keys = event.get("detail", {}).get("changed-tag-keys") or []
    return len(keys) == 1 and keys[0] in svc["added"]


def _resources(ctx, svc):
    return [_arn(ctx, svc)]


def _assert_detail(ctx, svc, event):
    d = event["detail"]
    key = d["changed-tag-keys"][0]
    assert key in svc["added"], f"changed-tag-keys was {d['changed-tag-keys']!r}"
    # The group holds its creation tags and every key added up to and including this one.
    upto = svc["added"][: svc["added"].index(key) + 1]
    want_tags = {_TAG["Key"]: _TAG["Value"], RUN_KEY: svc["token"],
                 **{k: f"v{k.split('-')[1]}" for k in upto}}
    got = {k: d.get(k) for k in ("changed-tag-keys", "service", "resource-type", "tags")}
    want = {"changed-tag-keys": [key], "service": "ec2", "resource-type": "security-group",
            "tags": want_tags}
    assert got == want, f"detail fields were {got!r}, expected {want!r}"
    assert isinstance(d.get("version"), (int, float)), f"version was {d.get('version')!r}"


_TAG = {"Key": "sim2real", "Value": CHECK}
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _budget(ctx, want_s):
    """``want_s``, cut to end before the runner stops this check: a quarter of what is left, at
    most 45 s, stays for the assertions and teardown."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(0.0, min(want_s, left - min(45.0, 0.25 * left)))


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
    """(url, arn) of a new standard queue; its teardown is registered before it exists."""
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=sqs.get_queue_url(QueueName=name)[
        "QueueUrl"]), *_QUEUE_GONE))
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    return url, arn


def _queue_policy(sqs, url, statement):
    """Set the queue's policy to one statement; it goes with the queue."""
    policy = {"Version": "2012-10-17", "Statement": [statement]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})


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
    _queue_policy(sqs, url, _events_may_send(arn, rule_arn))
    ctx.on_cleanup(_gone(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    got = events.put_rule(Name=rule, EventPattern=json.dumps(_pattern(svc)), Tags=[_TAG])["RuleArn"]
    assert got == rule_arn, f"PutRule returned {got!r}, expected {rule_arn!r}"
    ctx.on_cleanup(
        _gone(lambda: events.remove_targets(Rule=rule, Ids=["queue"]), "ResourceNotFoundException")
    )
    put = events.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": arn}])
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


@tags("axis:happy-path", "cap:c1", "concern:e2e", "concern:eventing", "dp:api", "edge:resourcegroupstaggingapi>events:deliver", "plane:data")
def run(ctx) -> None:
    """TagResources (Resource Groups Tagging API) adding one key to an EC2 security group puts a
    Tag Change on Resource event on the default bus; the rule's queue receives it naming the
    group, the service and resource type, the one changed key and every tag the group holds.

    Reference: https://docs.aws.amazon.com/tag-editor/latest/userguide/tag-monitor.html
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
