"""put-events-batch-whose-every-entry-fails-still-returns-http-200."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-batch-whose-every-entry-fails-still-returns-http-200"
GROUP = "entry-failures"
SERVICES = ["events", "sqs"]

_LABEL = {"Key": "sim2real", "Value": "put-events-all-failed"}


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


def _receive_markers(sqs, url: str) -> list[str]:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for m in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        out.append(json.loads(m["Body"])["detail"].get("marker", "?"))
    return out


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutEvents answers HTTP 200 when every entry in the batch fails, whether on a malformed
    Detail or a missing DetailType: each entry names its error and none is delivered.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.allfail.")

    bus = ctx.unique_name("sim2real-xsvc-allfail-")[:64]
    bus_arn = events.create_event_bus(Name=bus, Tags=[_LABEL])["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-allfail-")[:80],
                           tags={_LABEL["Key"]: _LABEL["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    q_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    rule = ctx.unique_name("sim2real-xsvc-allfail-")[:64]
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, Tags=[_LABEL],
                               EventPattern=json.dumps({"source": [source]}))["RuleArn"]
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

    # Positive control on the same wiring, re-sent until the new rule is live; the latency of
    # the delivering attempt sizes the absence window.
    for attempt in range(8):
        started = time.monotonic()
        control = events.put_events(Entries=[{"EventBusName": bus_arn, "Source": source,
                                              "DetailType": "probe",
                                              "Detail": json.dumps({"marker": "control"})}])
        assert control["FailedEntryCount"] == 0, f"the control entry failed: {control['Entries']!r}"
        seen: list[str] = []
        while "control" not in seen and time.monotonic() - started < 15:
            seen.extend(_receive_markers(sqs, url))
        if "control" in seen:
            break
        assert attempt < 7, "the control entry was never delivered in 8 tries"
    latency = time.monotonic() - started
    while _receive_markers(sqs, url):
        pass

    bad_details = ['{"marker": "unterminated"', "not json at all", '{"marker": "x",}']
    malformed = events.put_events(Entries=[
        {"EventBusName": bus_arn, "Source": source, "DetailType": "probe", "Detail": d}
        for d in bad_details])
    # Detail is valid JSON here, so an entry delivered by mistake would surface its marker.
    untyped = events.put_events(Entries=[
        {"EventBusName": bus_arn, "Source": source, "Detail": json.dumps({"marker": m})}
        for m in ("untyped-1", "untyped-2")])
    expected_errors = {
        "malformed": ("MalformedDetail", "Detail is malformed."),
        "untyped": ("InvalidArgument",
                    "Parameter DetailType is not valid. Reason: DetailType is a required argument."),
    }
    for label, resp, sent in (("malformed", malformed, len(bad_details)),
                              ("untyped", untyped, 2)):
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200, (
            f"the all-{label} batch answered HTTP {resp['ResponseMetadata']['HTTPStatusCode']}, "
            f"expected 200"
        )
        assert resp["FailedEntryCount"] == sent, (
            f"the all-{label} batch reported FailedEntryCount {resp['FailedEntryCount']!r}, "
            f"expected {sent}"
        )
        assert len(resp["Entries"]) == sent, (
            f"the all-{label} batch returned {len(resp['Entries'])} results for {sent} entries"
        )
        for i, entry in enumerate(resp["Entries"]):
            assert (entry.get("ErrorCode"), entry.get("ErrorMessage")) == expected_errors[label], (
                f"all-{label} entry {i} result was {entry!r}"
            )
            assert "EventId" not in entry, f"failed {label} entry {i} carried an EventId: {entry!r}"

    # The rule matches the source of every failed entry, so any delivery would land here.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    late: list[str] = []
    while time.monotonic() < window_end:
        late.extend(_receive_markers(sqs, url))
    assert late == [], f"failed entries were delivered anyway: {late!r}"

    after = events.put_events(Entries=[{"EventBusName": bus_arn, "Source": source,
                                        "DetailType": "probe",
                                        "Detail": json.dumps({"marker": "after"})}])
    assert after["FailedEntryCount"] == 0, f"the closing control failed: {after['Entries']!r}"
    tail: list[str] = []
    end = time.monotonic() + 120
    while "after" not in tail:
        assert time.monotonic() < end, f"the closing control never arrived; saw {tail!r}"
        tail.extend(_receive_markers(sqs, url))
    assert tail == ["after"], f"the queue received {tail!r}, expected only the closing control"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
