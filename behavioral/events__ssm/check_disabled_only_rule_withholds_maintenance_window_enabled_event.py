"""disabled-only-rule-withholds-maintenance-window-enabled-event."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disabled-only-rule-withholds-maintenance-window-enabled-event"
GROUP = "ssm-events"
SERVICES = ["events", "ssm"]

_DETAIL_TYPE = "Maintenance Window State-change Notification"
_EVENT_WAIT_S = 240
_ROUND_WAIT_S = 60
_TOGGLE_ROUNDS = 3


def _ignore_gone(undo, *gone_codes: str):
    """A teardown that raises unless the error is one of the resource's not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _bounded(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(15.0, min(cap_s, left - 45.0))


def _pull(sqs, url: str) -> list[dict]:
    """Everything the queue hands out in one receive, deleted and parsed."""
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for m in resp.get("Messages", []):
        out.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


def _status_list(evts: list[dict]) -> list:
    return sorted(e["detail"].get("status") for e in evts)


def _queue_with_rule(ctx, sqs, events, label: str, pattern: dict) -> str:
    """A queue fed by its own default-bus rule; every piece registers its own delete."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-xsvc-{label}q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_ignore_gone(
        lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    name = ctx.unique_name(f"sim2real-xsvc-{label}r-")
    rule_arn = events.put_rule(
        Name=name, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_ignore_gone(lambda: events.delete_rule(Name=name),
                                "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    result = events.put_targets(Rule=name, Targets=[{"Id": "sink", "Arn": arn}])
    ctx.on_cleanup(_ignore_gone(lambda: events.remove_targets(Rule=name, Ids=["sink"]),
                                "ResourceNotFoundException"))
    assert result["FailedEntryCount"] == 0, (
        f"PutTargets reported failures: {result['FailedEntries']!r}")
    return url


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule matching only status DISABLED gets a window's DISABLED notification but never its
    ENABLED one, while a rule without the status filter gets both from the same toggles.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-systems-manager-event-examples.html
    """
    ssm = ctx.client("ssm")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-xsvc-mwf-"),
        Schedule="cron(30 5 ? * SAT *)",
        Duration=2,
        Cutoff=1,
        AllowUnassociatedTargets=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(_ignore_gone(
        lambda: ssm.delete_maintenance_window(WindowId=window_id), "DoesNotExistException"))
    ssm.update_maintenance_window(WindowId=window_id, Enabled=False)

    base = {"source": ["aws.ssm"], "detail-type": [_DETAIL_TYPE]}
    every_url = _queue_with_rule(
        ctx, sqs, events, "all", {**base, "detail": {"window-id": [window_id]}})
    filtered_url = _queue_with_rule(
        ctx, sqs, events, "dis",
        {**base, "detail": {"window-id": [window_id], "status": ["DISABLED"]}})

    # Rules can miss events while they propagate, so the toggle repeats a bounded number of
    # times until the unfiltered rule has delivered both statuses.
    unfiltered: list[dict] = []
    filtered: list[dict] = []
    started = time.monotonic()
    deadline = started + _bounded(ctx, _EVENT_WAIT_S)
    for _round in range(_TOGGLE_ROUNDS):
        ssm.update_maintenance_window(WindowId=window_id, Enabled=True)
        ssm.update_maintenance_window(WindowId=window_id, Enabled=False)
        ssm.update_maintenance_window(WindowId=window_id, Enabled=True)
        round_end = min(deadline, time.monotonic() + _ROUND_WAIT_S)
        while time.monotonic() < round_end and (
            set(_status_list(unfiltered)) != {"ENABLED", "DISABLED"} or not filtered
        ):
            unfiltered.extend(_pull(sqs, every_url))
            filtered.extend(_pull(sqs, filtered_url))
        if (set(_status_list(unfiltered)) == {"ENABLED", "DISABLED"} and filtered) or (
            time.monotonic() >= deadline
        ):
            break
    latency = time.monotonic() - started
    assert set(_status_list(unfiltered)) == {"ENABLED", "DISABLED"}, (
        f"the unfiltered rule delivered statuses {_status_list(unfiltered)!r}; "
        f"expected both ENABLED and DISABLED"
    )
    assert filtered, "the DISABLED-only rule delivered nothing, not even the DISABLED notification"

    # Hold the filtered queue open for a window sized from the measured delivery time.
    hold_until = time.monotonic() + max(10.0, min(3 * latency, _bounded(ctx, 120.0)))
    while time.monotonic() < hold_until:
        filtered.extend(_pull(sqs, filtered_url))
        unfiltered.extend(_pull(sqs, every_url))
    depth = sqs.get_queue_attributes(
        QueueUrl=filtered_url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    assert depth == {"ApproximateNumberOfMessages": "0",
                     "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"the filtered queue still holds messages after the hold: {depth!r}"
    )
    statuses = _status_list(filtered)
    assert "ENABLED" not in statuses, (
        f"the DISABLED-only rule delivered statuses {statuses!r}; ENABLED must not match"
    )
    assert set(statuses) == {"DISABLED"}, f"the filtered rule delivered statuses {statuses!r}"
    assert all(e["detail"].get("window-id") == window_id for e in filtered), (
        "a filtered event names a window other than the one toggled"
    )
    disabled_ids = {e["id"] for e in unfiltered if e["detail"].get("status") == "DISABLED"}
    stray = {e["id"] for e in filtered} - disabled_ids
    assert not stray, (
        f"{len(stray)} event(s) at the filtered rule are not DISABLED notifications the "
        f"unfiltered rule also delivered"
    )
    assert ssm.get_maintenance_window(WindowId=window_id)["Enabled"] is True, (
        "the window does not read enabled after the final toggle"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
