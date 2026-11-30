"""maintenance-window-disable-and-enable-each-emit-a-state-change-event."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "maintenance-window-disable-and-enable-each-emit-a-state-change-event"
GROUP = "maintenance-window-events"
SERVICES = ["events", "ssm"]

_DETAIL_TYPE = "Maintenance Window State-change Notification"
_PROBE_SOURCE = "app.window.probe"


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


def _queue(ctx, sqs, name: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _route(ctx, events, sqs, rule: str, pattern: dict, url: str, queue_arn: str) -> str:
    """A default-bus rule delivering ``pattern`` matches to the queue, with the queue policy."""
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r), "ResourceNotFoundException"))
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
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    out = events.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, Ids=["queue"]),
                             "ResourceNotFoundException"))
    assert out["FailedEntryCount"] == 0, f"put_targets failed: {out['FailedEntries']!r}"
    return rule_arn


def _drain(sqs, url: str) -> list[dict]:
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
            if any(e.get("source") == source for e in _drain(sqs, url)):
                return
    raise AssertionError("no probe event reached the queue through its rule after 10 sends")


def _collect_until(ctx, sqs, url: str, seen: list[dict], done, what: str, budget_s: float = 150.0) -> None:
    deadline = time.monotonic() + max(20.0, min(budget_s, _time_left(ctx) - 60))
    while not done(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not arrive; received {seen!r}")
        seen.extend(_drain(sqs, url))


@tags("axis:happy-path", "cap:c1", "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """Disabling and then enabling a maintenance window each emit an aws.ssm state-change event
    on the default bus naming the window and its new status, so a rule can route on that status.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-systems-manager-event-examples.html
    """
    ssm = ctx.client("ssm")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-xsvc-mw-"), Schedule="cron(0 3 ? * SUN *)", Duration=1,
        Cutoff=0, AllowUnassociatedTargets=False, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(_teardown(lambda w=window_id: ssm.delete_maintenance_window(WindowId=w),
                             "DoesNotExistException"))
    assert ssm.get_maintenance_window(WindowId=window_id)["Enabled"] is True, (
        "a new maintenance window was not reported enabled"
    )

    all_url, all_arn = _queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-mwall-"))
    on_url, on_arn = _queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-mwon-"))
    probe = ctx.unique_name("probe-")
    all_rule_arn = _route(ctx, events, sqs, ctx.unique_name("sim2real-xsvc-mwall-"), {
        "$or": [{"source": ["aws.ssm"], "detail": {"window-id": [window_id]}},
                {"source": [_PROBE_SOURCE], "detail": {"probe": [probe]}}],
    }, all_url, all_arn)
    _route(ctx, events, sqs, ctx.unique_name("sim2real-xsvc-mwon-"), {
        "$or": [{"source": ["aws.ssm"], "detail": {"window-id": [window_id], "status": ["ENABLED"]}},
                {"source": [_PROBE_SOURCE], "detail": {"probe": [probe]}}],
    }, on_url, on_arn)
    partition = all_rule_arn.split(":")[1]
    window_arn = f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:maintenancewindow/{window_id}"

    _await_routing(events, sqs, all_url, _PROBE_SOURCE, probe)
    _await_routing(events, sqs, on_url, _PROBE_SOURCE, probe)
    seen_all: list[dict] = []
    seen_on: list[dict] = []

    def _statuses(seen):
        return [e["detail"].get("status") for e in seen if e.get("source") == "aws.ssm"]

    ssm.update_maintenance_window(WindowId=window_id, Enabled=False)
    _collect_until(ctx, sqs, all_url, seen_all, lambda s: "DISABLED" in _statuses(s),
                   "a DISABLED state-change event")
    ssm.update_maintenance_window(WindowId=window_id, Enabled=True)
    _collect_until(ctx, sqs, all_url, seen_all, lambda s: "ENABLED" in _statuses(s),
                   "an ENABLED state-change event")
    _collect_until(ctx, sqs, on_url, seen_on, lambda s: "ENABLED" in _statuses(s),
                   "an ENABLED state-change event on the status-filtered rule")

    assert ssm.get_maintenance_window(WindowId=window_id)["Enabled"] is True, (
        "the window did not read back enabled after the second update"
    )
    for event in [e for e in seen_all + seen_on if e.get("source") == "aws.ssm"]:
        assert event["detail-type"] == _DETAIL_TYPE, (
            f"state-change event detail-type was {event['detail-type']!r}, expected {_DETAIL_TYPE!r}"
        )
        assert event["resources"] == [window_arn], (
            f"event resources were {event['resources']!r}, expected only the window's ARN"
        )
        assert event["account"] == ctx.account and event["region"] == ctx.region, (
            f"event account/region were {event['account']!r}/{event['region']!r}"
        )
        assert set(event["detail"]) >= {"window-id", "status"}, (
            f"event detail keys were {sorted(event['detail'])!r}, expected window-id and status"
        )
    assert set(_statuses(seen_all)) == {"DISABLED", "ENABLED"}, (
        f"catch-all rule saw statuses {_statuses(seen_all)!r}, expected DISABLED and ENABLED"
    )
    # The DISABLED event reached the catch-all queue before ENABLED was sent, so had the
    # status filter not held, it would already be on the filtered queue too.
    assert set(_statuses(seen_on)) == {"ENABLED"}, (
        f"the ENABLED-only rule delivered statuses {_statuses(seen_on)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
