"""create-ops-item-priority-above-five-rejected-and-emits-no-create-event."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ops-item-priority-above-five-rejected-and-emits-no-create-event"
GROUP = "opscenter-events"
SERVICES = ["events", "ssm"]

_PROBE_SOURCE = "app.opsitem.probe"


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _receive(sqs, url: str) -> list[dict]:
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in msgs]


def _await_routing(events, sqs, url: str, source: str, probe: str) -> None:
    """Send probe events until one reaches ``url``: a rule routes only once it has propagated."""
    for _ in range(10):
        sent = events.put_events(Entries=[{"Source": source, "DetailType": "Probe",
                                           "Detail": json.dumps({"probe": probe})}])
        assert sent["FailedEntryCount"] == 0, f"probe put_events failed: {sent['Entries']!r}"
        until = time.monotonic() + 10
        while time.monotonic() < until:
            if any(e.get("source") == source for e in _receive(sqs, url)):
                return
    raise AssertionError("no probe event reached the queue through its rule after 10 sends")


def _titles(ssm, fragment: str) -> list[str]:
    pages = ssm.get_paginator("describe_ops_items").paginate(OpsItemFilters=[
        {"Key": "Title", "Values": [fragment], "Operator": "Contains"}])
    return [s["Title"] for p in pages for s in p["OpsItemSummaries"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateOpsItem with Priority 6, above the 1-5 range, is refused, stores no OpsItem and emits
    no "OpsItem Create" event, while the same request at Priority 5 is stored and emitted.
    """
    ssm = ctx.client("ssm")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-oiprio-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    base = ctx.unique_name("certificate renewal overdue ")
    refused_title, kept_title = f"{base} p6", f"{base} p5"
    rule = ctx.unique_name("sim2real-xsvc-oiprio-")
    probe = ctx.unique_name("probe-")
    pattern = {"$or": [
        {"source": ["aws.ssm"], "detail-type": ["OpsItem Create"], "detail": {"title": [{"prefix": base}]}},
        {"source": [_PROBE_SOURCE], "detail": {"probe": [probe]}},
    ]}
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "inbox", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["inbox"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"put_targets failed: {put['FailedEntries']!r}"

    _await_routing(events, sqs, url, _PROBE_SOURCE, probe)

    request = {"Description": "The service certificate expires in three days.",
               "Source": "cert-monitor", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
    got = _refusal(lambda: ssm.create_ops_item(Title=refused_title, Priority=6, **request))
    assert got == ("ValidationException", (
        "1 validation error detected: Value at 'priority' failed to satisfy constraint: "
        "Member must have value less than or equal to 5")), f"Priority 6 was refused with {got!r}"

    # The legal neighbour, sent after the refusal: its event arriving bounds the refused one's.
    kept_id = ssm.create_ops_item(Title=kept_title, Priority=5, **request)["OpsItemId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_ops_item(OpsItemId=kept_id),
                             "OpsItemNotFoundException"))
    start = time.monotonic()
    deadline = start + max(20.0, min(150.0, _time_left(ctx) - 90))
    seen: list[dict] = []
    while not any(e["detail"].get("title") == kept_title for e in seen if e.get("source") == "aws.ssm"):
        if time.monotonic() > deadline:
            raise AssertionError(f"the Priority 5 OpsItem's create event never arrived; got {seen!r}")
        seen.extend(_receive(sqs, url))
    latency = time.monotonic() - start

    # Hold the queue open well past the control's latency for any late event about the refused item.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        seen.extend(_receive(sqs, url))
    seen = [e for e in seen if e.get("source") == "aws.ssm"]
    titles = [e["detail"].get("title") for e in seen]
    assert set(titles) == {kept_title}, (
        f"create events delivered for titles {titles!r}; only the Priority 5 item should emit one"
    )
    assert seen[0]["detail"]["ops-item-id"] == kept_id, (
        "the delivered create event names a different OpsItem than the one created"
    )

    listed = time.monotonic() + 60
    token = base.rsplit(" ", 1)[1]  # DescribeOpsItems takes a Title filter of 4 to 20 characters
    stored = _titles(ssm, token)
    while kept_title not in stored:
        if time.monotonic() > listed:
            raise AssertionError(f"the Priority 5 OpsItem never listed in DescribeOpsItems: {stored!r}")
        time.sleep(2)
        stored = _titles(ssm, token)
    assert refused_title not in stored, f"the refused OpsItem was stored anyway: {stored!r}"
    assert ssm.get_ops_item(OpsItemId=kept_id)["OpsItem"]["Priority"] == 5, (
        "the accepted OpsItem did not read back Priority 5"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
