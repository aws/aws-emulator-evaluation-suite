"""window-target-registration-events-filtered-by-status-withhold-registered-and-updated."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "window-target-registration-events-filtered-by-status-withhold-registered-and-updated"
GROUP = "maintenance-window-events"
SERVICES = ["events", "ssm"]

_DETAIL_TYPE = "Maintenance Window Target Registration Notification"
_READY_SOURCE = "custom.readiness"


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wire_queue(ctx, events, sqs, rule: str, pattern: dict) -> str:
    """A queue receiving every event ``rule`` matches on the default bus; returns its URL."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-mwq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r), "ResourceNotFoundException"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": qarn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    out = events.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": qarn}])
    assert out["FailedEntryCount"] == 0, f"PutTargets refused the queue: {out['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, Ids=["queue"]),
                             "ResourceNotFoundException"))
    return url


def _drain(sqs, url: str) -> list:
    """Receive and delete what is waiting on ``url``; returns the parsed events."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for m in got.get("Messages", []):
        out.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


def _await_ready(ctx, events, sqs, urls_tokens: dict, seen: dict) -> None:
    """Send readiness events until each queue has received its own token."""
    pending = dict(urls_tokens)
    deadline = time.monotonic() + max(30.0, min(180.0, _time_left(ctx) - 240))
    sends = 0
    while pending:
        if sends < 12:
            entries = [{"Source": _READY_SOURCE, "DetailType": "readiness",
                        "Detail": json.dumps({"token": t})} for t in pending.values()]
            res = events.put_events(Entries=entries)
            assert res["FailedEntryCount"] == 0, f"PutEvents refused readiness events: {res!r}"
            sends += 1
        for url in list(pending):
            for ev in _drain(sqs, url):
                if ev.get("source") == _READY_SOURCE and ev["detail"].get("token") == pending.get(url):
                    pending.pop(url, None)
                else:
                    seen[url].append(ev)
        if pending and time.monotonic() > deadline:
            raise AssertionError(f"{len(pending)} rule(s) never delivered their readiness event")
        if pending:
            time.sleep(2)


@tags("axis:negative-delivery", "cap:c4", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Registering, updating and deregistering a window target emits REGISTERED, UPDATED and
    DEREGISTERED events; a rule matching only DEREGISTERED receives that one and never the others.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/reference-eventbridge-events.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    ssm = ctx.client("ssm")

    start = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30))
    window_id = ssm.create_maintenance_window(
        Name=ctx.unique_name("sim2real-xsvc-mw-"), Schedule="cron(0 3 ? * SUN *)",
        StartDate=start.strftime("%Y-%m-%dT%H:%M:%SZ"), Duration=1, Cutoff=0,
        AllowUnassociatedTargets=False, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_maintenance_window(WindowId=window_id),
                             "DoesNotExistException"))
    assert re.fullmatch(r"mw-[0-9a-f]{17}", window_id), (
        f"the window id is not mw- and 17 hex digits ({len(window_id)} characters)")

    tok_all, tok_dereg = ctx.unique_name("all-"), ctx.unique_name("dereg-")
    base = {"source": ["aws.ssm"], "detail-type": [_DETAIL_TYPE], "detail": {"window-id": [window_id]}}
    filtered = json.loads(json.dumps(base))
    filtered["detail"]["status"] = ["DEREGISTERED"]
    url_all = _wire_queue(ctx, events, sqs, ctx.unique_name("sim2real-xsvc-mwall-"), {"$or": [
        base, {"source": [_READY_SOURCE], "detail": {"token": [tok_all]}}]})
    url_dereg = _wire_queue(ctx, events, sqs, ctx.unique_name("sim2real-xsvc-mwdrg-"), {"$or": [
        filtered, {"source": [_READY_SOURCE], "detail": {"token": [tok_dereg]}}]})
    seen = {url_all: [], url_dereg: []}
    _await_ready(ctx, events, sqs, {url_all: tok_all, url_dereg: tok_dereg}, seen)

    def collect_until(status: str) -> None:
        """Drain both queues until the unfiltered rule has delivered ``status``."""
        deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 120))
        while True:
            seen[url_all].extend(_drain(sqs, url_all))
            seen[url_dereg].extend(_drain(sqs, url_dereg))
            got = [e["detail"].get("status") for e in seen[url_all]]
            if status in got:
                return
            if time.monotonic() > deadline:
                raise AssertionError(f"no {status} event; the unfiltered rule delivered {got!r}")

    # Each change waits for its own event, so the three notifications are emitted one at a time.
    tag_key = ctx.unique_name("mwkey")
    t0 = time.monotonic()
    target_id = ssm.register_target_with_maintenance_window(
        WindowId=window_id, ResourceType="INSTANCE", OwnerInformation="registration-events",
        Targets=[{"Key": f"tag:{tag_key}", "Values": ["planned"]}],
    )["WindowTargetId"]
    ctx.on_cleanup(_teardown(
        lambda: ssm.deregister_target_from_maintenance_window(WindowId=window_id, WindowTargetId=target_id),
        "DoesNotExistException"))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", target_id), (
        f"the window target id is not a UUID ({len(target_id)} characters)")
    collect_until("REGISTERED")
    latency = time.monotonic() - t0
    ssm.update_maintenance_window_target(WindowId=window_id, WindowTargetId=target_id,
                                         Targets=[{"Key": f"tag:{tag_key}", "Values": ["revised"]}])
    collect_until("UPDATED")
    ssm.deregister_target_from_maintenance_window(WindowId=window_id, WindowTargetId=target_id)
    collect_until("DEREGISTERED")

    left = ssm.describe_maintenance_window_targets(WindowId=window_id)["Targets"]
    assert left == [], f"the window still lists {len(left)} target(s) after deregistration"

    window_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:maintenancewindow/{window_id}"
    target_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:windowtarget/{target_id}"

    for ev in seen[url_all]:
        assert ev["source"] == "aws.ssm" and ev["detail-type"] == _DETAIL_TYPE, (
            f"unexpected event on the unfiltered rule: {ev['source']!r} / {ev['detail-type']!r}")
        assert ev["detail"]["window-target-id"] == target_id, (
            f"event names a window target of shape {len(ev['detail'].get('window-target-id', ''))} chars, "
            "not the registered one")
        assert ev["account"] == ctx.account and ev["region"] == ctx.region, (
            f"event region {ev['region']!r} differs from {ctx.region!r} or its account is not the caller's")
        assert window_arn in ev["resources"] and set(ev["resources"]) <= {window_arn, target_arn}, (
            f"event resources hold {len(ev['resources'])} ARN(s) for status "
            f"{ev['detail'].get('status')!r}: window ARN {window_arn in ev['resources']}, "
            f"window-target ARN {target_arn in ev['resources']}, "
            f"kinds {[r.split(':')[5].split('/')[0] for r in ev['resources']]!r}")

    # The unfiltered twin already carried REGISTERED and UPDATED; hold the filtered queue past it.
    end = time.monotonic() + max(10.0, 3 * latency)
    deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60))
    while True:
        seen[url_dereg].extend(_drain(sqs, url_dereg))
        arrived = any(e["detail"].get("status") == "DEREGISTERED" for e in seen[url_dereg])
        if arrived and time.monotonic() >= end:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the DEREGISTERED-only rule never delivered the deregistration")
    statuses = [e["detail"].get("status") for e in seen[url_dereg]]
    assert set(statuses) == {"DEREGISTERED"}, (
        f"the DEREGISTERED-only rule delivered statuses {statuses!r}")
    assert all(e["detail"]["window-target-id"] == target_id for e in seen[url_dereg]), (
        "the DEREGISTERED-only rule delivered an event for another window target")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
