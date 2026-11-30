"""put-events-failed-entry-count-matches-the-entries-the-consumer-never-receives."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-failed-entry-count-matches-the-entries-the-consumer-never-receives"
GROUP = "entry-failures"
SERVICES = ["events", "sqs"]

_LABEL = {"Key": "sim2real", "Value": "put-events-failed-count"}
_ERRORS = {
    "malformed": ("MalformedDetail", "Detail is malformed."),
    "no-type": ("InvalidArgument",
                "Parameter DetailType is not valid. Reason: DetailType is a required argument."),
    "no-source": ("InvalidArgument",
                  "Parameter Source is not valid. Reason: Source is a required argument."),
}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drain(sqs, url: str) -> list[dict]:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for m in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        out.append(json.loads(m["Body"]))
    return out


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """FailedEntryCount equals the entries answered with an ErrorCode, and the consumer receives
    exactly the other entries, each under the EventId PutEvents returned at its position.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    run_id = ctx.unique_name("r-")

    bus = ctx.unique_name("sim2real-xsvc-fcount-")[:64]
    events.create_event_bus(Name=bus, Tags=[_LABEL])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-fcount-")[:80],
                           tags={_LABEL["Key"]: _LABEL["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    q_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    # The pattern keys on the run id alone, so it would route a failed entry that carries it.
    rule = ctx.unique_name("sim2real-xsvc-fcount-")[:64]
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, Tags=[_LABEL],
                               EventPattern=json.dumps({"detail": {"run": [run_id]}}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": q_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "sink", "Arn": q_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, EventBusName=bus,
                                                           Ids=["sink"]),
                             "ResourceNotFoundException"))

    def detail(tag: str) -> str:
        return json.dumps({"run": run_id, "tag": tag})

    # A rule is not live the instant PutRule returns; prove it delivers before the graded batch.
    for attempt in range(8):
        ready = events.put_events(Entries=[{"EventBusName": bus, "Source": "sim2real.fcount",
                                            "DetailType": "probe", "Detail": detail("ready")}])
        assert ready["FailedEntryCount"] == 0, f"readiness entry failed: {ready['Entries']!r}"
        until = time.monotonic() + 15
        tags_seen: list[str] = []
        while "ready" not in tags_seen and time.monotonic() < until:
            tags_seen.extend(env["detail"]["tag"] for env in _drain(sqs, url))
        if "ready" in tags_seen:
            break
        assert attempt < 7, "the rule never delivered a readiness event in 8 tries"
    while _drain(sqs, url):
        pass

    # Failures sit between successes so a count taken from either end would be off.
    plan = [
        ("ok-1", {"Source": "sim2real.fcount", "DetailType": "probe", "Detail": detail("ok-1")}),
        ("malformed", {"Source": "sim2real.fcount", "DetailType": "probe",
                       "Detail": '{"run": "' + run_id + '", "tag": '}),
        ("ok-2", {"Source": "sim2real.fcount", "DetailType": "probe", "Detail": detail("ok-2")}),
        ("no-type", {"Source": "sim2real.fcount", "Detail": detail("no-type")}),
        ("no-source", {"DetailType": "probe", "Detail": detail("no-source")}),
        ("ok-3", {"Source": "sim2real.fcount", "DetailType": "probe", "Detail": detail("ok-3")}),
    ]
    started = time.monotonic()
    resp = events.put_events(Entries=[dict(e, EventBusName=bus) for _, e in plan])
    results = resp["Entries"]
    assert len(results) == len(plan), f"{len(results)} results for {len(plan)} entries"

    with_error = [i for i, r in enumerate(results) if "ErrorCode" in r]
    assert resp["FailedEntryCount"] == len(with_error) == 3, (
        f"FailedEntryCount {resp['FailedEntryCount']!r} with {len(with_error)} errored results, "
        f"expected both 3"
    )
    event_ids: dict[str, str] = {}
    for (tag, _), r in zip(plan, results):
        if tag.startswith("ok-"):
            assert set(r) == {"EventId"}, f"entry {tag} result was {r!r}, expected only an EventId"
            event_ids[tag] = r["EventId"]
        else:
            assert (r.get("ErrorCode"), r.get("ErrorMessage")) == _ERRORS[tag], (
                f"entry {tag} result was {r!r}"
            )
            assert "EventId" not in r, f"failed entry {tag} carried an EventId: {r!r}"
    assert len(set(event_ids.values())) == 3, f"EventIds are not distinct: {event_ids!r}"

    got: dict[str, str] = {}
    while set(got) != set(event_ids):
        assert time.monotonic() - started < 120, (
            f"the consumer received {sorted(got)!r} within 120s, expected {sorted(event_ids)!r}"
        )
        for env in _drain(sqs, url):
            got[env["detail"]["tag"]] = env["id"]
    latency = time.monotonic() - started
    assert got == event_ids, (
        f"delivered event ids do not match the EventIds returned per position: "
        f"{len([t for t in got if got[t] != event_ids.get(t)])} mismatched"
    )

    # Of the entries that failed, two carry the run id, so the rule would deliver them.
    end = time.monotonic() + max(10.0, 3 * latency)
    extra: list[str] = []
    while time.monotonic() < end:
        extra.extend(env["detail"]["tag"] for env in _drain(sqs, url))
    assert [t for t in extra if not t.startswith("ok-")] == [], (
        f"failed entries reached the consumer: {extra!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
