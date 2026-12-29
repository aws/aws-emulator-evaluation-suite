"""put-events-missing-members-report-source-then-detail-type-then-detail-ahead-of-malformed-detail-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-missing-members-report-source-then-detail-type-then-detail-ahead-of-malformed-detail-rejected"
GROUP = "put-events"
SERVICES = ["events"]

_TAG = {"Key": "purpose", "Value": "put-events-member-order"}


def _required(member: str) -> tuple:
    return ("InvalidArgument", f"Parameter {member} is not valid. Reason: {member} is a required argument.")


_MALFORMED = ("MalformedDetail", "Detail is malformed.")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _marks(sqs, url: str) -> list[str]:
    """One short receive: delete each event and return the ``tag`` its detail carries."""
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    found = []
    for msg in resp.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        detail = json.loads(msg["Body"]).get("detail")
        found.append(detail.get("tag", "<no tag>") if isinstance(detail, dict) else "<no tag>")
    return found


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An entry missing several of Source, DetailType and Detail reports the first in that order, and
    a missing member outranks a malformed Detail; only the complete entries in the batch are routed.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name()[:64]
    bus_arn = events.create_event_bus(Name=bus, Tags=[_TAG])["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=ctx.unique_name()[:80],
                           tags={_TAG["Key"]: _TAG["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    rule = ctx.unique_name()[:64]
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, Tags=[_TAG],
                               EventPattern=json.dumps({"account": [ctx.account]}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "sink", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, EventBusName=bus,
                                                           Ids=["sink"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"

    def entry(tag: str | None, **members) -> dict:
        body = {"EventBusName": bus_arn, **members}
        if tag is not None:
            body["Detail"] = json.dumps({"tag": tag})
        return body

    # The rule may need a moment before it matches; the first complete entry is resent until seen.
    seen: list[str] = []
    warm_by = time.monotonic() + 120
    while "primer" not in seen:
        assert time.monotonic() < warm_by, f"the primer never arrived in 120 s; saw {seen!r}"
        sent = time.monotonic()
        first = events.put_events(Entries=[entry("primer", Source="app.member-order", DetailType="o")])
        assert first["FailedEntryCount"] == 0, f"the primer failed: {first['Entries']!r}"
        while "primer" not in seen and time.monotonic() - sent < 15:
            seen.extend(_marks(sqs, url))
    latency = time.monotonic() - sent

    cases = [
        (entry("complete-a", Source="app.member-order", DetailType="o"), None),
        (entry(None, Source="app.member-order", DetailType="o"), _required("Detail")),
        (entry("no-type", Source="app.member-order"), _required("DetailType")),
        (entry(None, Source="app.member-order", DetailType="o", Detail="{tag"), _MALFORMED),
        (entry(None, DetailType="o", Detail="{tag"), _required("Source")),
        (entry(None, Source="app.member-order", Detail="{tag"), _required("DetailType")),
        (entry("only-detail"), _required("Source")),
        (entry(None, Source="app.member-order"), _required("DetailType")),
        (entry(None, DetailType="o"), _required("Source")),
        (entry("complete-b", Source="app.member-order", DetailType="o"), None),
    ]
    resp = events.put_events(Entries=[c[0] for c in cases])
    assert resp["FailedEntryCount"] == 8, f"FailedEntryCount was {resp['FailedEntryCount']!r}, expected 8"
    assert len(resp["Entries"]) == len(cases), f"{len(resp['Entries'])} results for {len(cases)} entries"
    for i, ((_, want), got) in enumerate(zip(cases, resp["Entries"])):
        if want is None:
            assert set(got) == {"EventId"}, f"complete entry {i} returned {got!r}"
        else:
            assert (got.get("ErrorCode"), got.get("ErrorMessage")) == want and "EventId" not in got, (
                f"entry {i} returned {got!r}, expected {want!r}"
            )

    arrived: list[str] = []
    deadline = time.monotonic() + 120
    while not {"complete-a", "complete-b"} <= set(arrived):
        assert time.monotonic() < deadline, f"the complete entries never both arrived; saw {arrived!r}"
        arrived.extend(_marks(sqs, url))
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        arrived.extend(_marks(sqs, url))
    # A late copy of the primer is a legal redelivery; any other tag came from a failed entry.
    assert set(arrived) <= {"complete-a", "complete-b", "primer"}, f"the queue received {arrived!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
