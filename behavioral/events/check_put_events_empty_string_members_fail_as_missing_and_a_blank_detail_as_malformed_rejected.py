"""put-events-empty-string-members-fail-as-missing-and-a-blank-detail-as-malformed-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-empty-string-members-fail-as-missing-and-a-blank-detail-as-malformed-rejected"
GROUP = "entry-validation"
SERVICES = ["events"]

_MARK = {"Key": "sim2real", "Value": "put-events-empty-members"}
_MISSING = "Parameter {0} is not valid. Reason: {0} is a required argument."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pull(sqs, url: str) -> list[dict]:
    """One short receive; every message is deleted and returned as its parsed envelope."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    envelopes = []
    for msg in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        envelopes.append(json.loads(msg["Body"]))
    return envelopes


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An entry whose Source, DetailType or Detail is the empty string fails as if the member were
    missing (InvalidArgument), a whitespace-only Detail fails as MalformedDetail, and neither is
    delivered; a Detail padded with whitespace is accepted and delivered as its JSON object.
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    run_id = ctx.unique_name("run-")
    source = ctx.unique_name("sim2real.emptymembers.")

    bus = ctx.unique_name("sim2real-emptymembers-")[:64]
    events.create_event_bus(Name=bus, Tags=[_MARK])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-emptymembers-")[:80],
                           tags={_MARK["Key"]: _MARK["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    # Every event on this bus carries this account, so the rule would route any entry the bus
    # accepted, including one with an empty Source or DetailType.
    rule = ctx.unique_name("sim2real-emptymembers-")[:64]
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, Tags=[_MARK],
                               EventPattern=json.dumps({"account": [ctx.account]}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    added = events.put_targets(Rule=rule, EventBusName=bus,
                               Targets=[{"Id": "inbox", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, EventBusName=bus,
                                                           Ids=["inbox"]),
                             "ResourceNotFoundException"))
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"

    # A new rule may not route at once: resend a readiness entry until one arrives.
    latency = None
    for attempt in range(8):
        sent_at = time.monotonic()
        ready = events.put_events(Entries=[{
            "EventBusName": bus, "Source": source, "DetailType": "readiness",
            "Detail": json.dumps({"run": run_id, "tag": "ready"})}])
        assert ready["FailedEntryCount"] == 0, f"the readiness entry failed: {ready['Entries']!r}"
        while time.monotonic() - sent_at < 15:
            if any(e["detail"].get("tag") == "ready" for e in _pull(sqs, url)):
                latency = time.monotonic() - sent_at
                break
        if latency is not None:
            break
        assert attempt < 7, "the rule delivered no readiness entry in 8 attempts"
    while _pull(sqs, url):
        pass

    def body(tag: str) -> str:
        return json.dumps({"run": run_id, "tag": tag})

    padded_text = '  \n{"run": "' + run_id + '", "tag": "padded"}\t '
    plan = [
        ("first", {"Source": source, "DetailType": "graded", "Detail": body("first")}),
        ("empty-source", {"Source": "", "DetailType": "graded", "Detail": body("empty-source")}),
        ("empty-type", {"Source": source, "DetailType": "", "Detail": body("empty-type")}),
        ("empty-detail", {"Source": source, "DetailType": "empty-detail", "Detail": ""}),
        ("blank-detail", {"Source": source, "DetailType": "blank-detail", "Detail": "  \t "}),
        ("padded", {"Source": source, "DetailType": "graded", "Detail": padded_text}),
        ("last", {"Source": source, "DetailType": "graded", "Detail": body("last")}),
    ]
    refused = {
        "empty-source": ("InvalidArgument", _MISSING.format("Source")),
        "empty-type": ("InvalidArgument", _MISSING.format("DetailType")),
        "empty-detail": ("InvalidArgument", _MISSING.format("Detail")),
        "blank-detail": ("MalformedDetail", "Detail is malformed."),
    }
    started = time.monotonic()
    resp = events.put_events(Entries=[dict(entry, EventBusName=bus) for _, entry in plan])
    results = resp["Entries"]
    assert len(results) == len(plan), f"{len(results)} results for {len(plan)} entries"
    assert resp["FailedEntryCount"] == len(refused), (
        f"FailedEntryCount was {resp['FailedEntryCount']!r}, expected {len(refused)}"
    )

    accepted: dict[str, str] = {}
    for (label, _), result in zip(plan, results):
        if label in refused:
            got = (result.get("ErrorCode"), result.get("ErrorMessage"))
            assert got == refused[label], f"entry {label} answered {result!r}, expected {refused[label]!r}"
            assert "EventId" not in result, f"refused entry {label} carried an EventId: {result!r}"
        else:
            assert set(result) == {"EventId"}, f"entry {label} answered {result!r}, expected an EventId"
            accepted[result["EventId"]] = label

    delivered: dict[str, dict] = {}
    strays: list[dict] = []
    while set(delivered) != set(accepted):
        assert time.monotonic() - started < 120, (
            f"within 120 s only {sorted(accepted[i] for i in delivered)!r} of "
            f"{sorted(accepted.values())!r} were delivered"
        )
        for env in _pull(sqs, url):
            if env["id"] in accepted:
                delivered[env["id"]] = env
            elif env.get("detail-type") != "readiness":
                strays.append(env)
    by_label = {accepted[i]: env for i, env in delivered.items()}
    assert by_label["padded"]["detail"] == {"run": run_id, "tag": "padded"}, (
        f"the padded Detail was delivered as {by_label['padded']['detail']!r}"
    )
    for label in ("first", "last"):
        assert by_label[label]["detail"] == {"run": run_id, "tag": label}, (
            f"entry {label} was delivered with detail {by_label[label]['detail']!r}"
        )

    # The refused entries carry this account, so the rule would deliver any the bus kept; a late
    # readiness duplicate is legal and is not counted.
    graded_latency = time.monotonic() - started
    window_end = time.monotonic() + max(10.0, 3 * latency, 3 * graded_latency)
    while time.monotonic() < window_end:
        strays.extend(env for env in _pull(sqs, url)
                      if env["id"] not in accepted and env.get("detail-type") != "readiness")
    assert strays == [], (
        f"{len(strays)} event(s) other than the accepted entries reached the queue: "
        f"{[(e.get('detail-type'), e.get('source'), e.get('detail')) for e in strays]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
