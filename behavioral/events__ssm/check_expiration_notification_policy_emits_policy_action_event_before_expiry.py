"""expiration-notification-policy-emits-policy-action-event-before-expiry."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "expiration-notification-policy-emits-policy-action-event-before-expiry"
GROUP = "parameter-policies"
SERVICES = ["events", "ssm"]

_DETAIL_TYPE = "Parameter Store Policy Action"
# Seconds from now until each notification falls due (its expiry minus its lead time).
_DUE_IN_S = 60


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _queue_for_rule(ctx, sqs, rule_arn: str, name: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _drain(sqs, url: str) -> list[dict]:
    got = []
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    for msg in resp.get("Messages", []):
        got.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return got


def _put_with_policies(ssm, name: str, expires: datetime, before: str, unit: str) -> None:
    policies = [
        {"Type": "Expiration", "Version": "1.0", "Attributes": {"Timestamp": _iso(expires)}},
        {"Type": "ExpirationNotification", "Version": "1.0",
         "Attributes": {"Before": before, "Unit": unit}},
    ]
    ssm.put_parameter(Name=name, Value="lead-time", Type="String", Tier="Advanced",
                      Policies=json.dumps(policies))


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An ExpirationNotification policy with a lead time in Hours or in Days puts a Parameter Store
    Policy Action event on the default bus ahead of expiry, while the parameter still exists.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-policies.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-cwe.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    ssm = ctx.client("ssm")
    base = ctx.unique_name("sim2real-xsvc-exp-")
    by_hours = f"/{base}/hours"
    by_days = f"/{base}/days"

    rule = base
    pattern = {"source": ["aws.ssm"], "detail-type": [_DETAIL_TYPE],
               "detail": {"parameter-name": [by_hours, by_days]}}
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    url, queue_arn = _queue_for_rule(ctx, sqs, rule_arn, base)
    events.put_targets(Rule=rule, Targets=[{"Id": "q", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["q"]),
                             "ResourceNotFoundException"))

    now = datetime.now(timezone.utc).replace(microsecond=0)
    lead = timedelta(seconds=_DUE_IN_S)
    hours_expiry = now + timedelta(hours=1) + lead
    days_expiry = now + timedelta(days=1) + lead
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=by_hours), "ParameterNotFound"))
    _put_with_policies(ssm, by_hours, hours_expiry, "1", "Hours")
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=by_days), "ParameterNotFound"))
    _put_with_policies(ssm, by_days, days_expiry, "1", "Days")

    seen: dict[str, dict] = {}
    # Policies are enforced by periodic scans, so the wait takes all but the closing reads' share.
    deadline = time.monotonic() + max(60.0, (ctx.time_left() or 1500.0) - 45.0)
    while set(seen) != {by_hours, by_days} and time.monotonic() < deadline:
        for event in _drain(sqs, url):
            name = event.get("detail", {}).get("parameter-name")
            if name in (by_hours, by_days):
                seen.setdefault(name, event)
    assert set(seen) == {by_hours, by_days}, (
        f"policy action events arrived for {sorted(seen)!r}; expected both parameters: {seen!r}"
    )

    for name, expires, unit in ((by_hours, hours_expiry, "Hours"), (by_days, days_expiry, "Days")):
        event = seen[name]
        detail = event["detail"]
        arn = ssm.get_parameter(Name=name)["Parameter"]["ARN"]
        assert (event["source"], event["detail-type"]) == ("aws.ssm", _DETAIL_TYPE), (
            f"{unit}: envelope was {event['source']!r} / {event['detail-type']!r}"
        )
        assert event["resources"] == [arn], f"{unit}: resources were {event['resources']!r}"
        assert event["account"] == ctx.account, f"{unit}: account shape {len(event['account'])!r}"
        assert detail["policy-type"] == "ExpirationNotification", f"{unit}: {detail!r}"
        assert detail["parameter-type"] == "String", f"{unit}: {detail!r}"
        assert detail["action-status"] == "SUCCESS", f"{unit}: {detail!r}"
        written = {"Type": "ExpirationNotification", "Version": "1.0",
                   "Attributes": {"Before": "1", "Unit": unit}}
        assert json.loads(detail["policy-content"]) == written, (
            f"{unit}: policy-content was {detail['policy-content']!r}, expected {written!r}"
        )
        sent = datetime.strptime(event["time"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        assert sent < expires, f"{unit}: event time {event['time']!r} is not before {_iso(expires)}"

    def _statuses() -> dict[str, dict[str, str]]:
        found = {}
        for page in ssm.get_paginator("describe_parameters").paginate(
                ParameterFilters=[{"Key": "Name", "Values": [by_hours, by_days]}]):
            for p in page["Parameters"]:
                found[p["Name"]] = {x["PolicyType"]: x["PolicyStatus"] for x in p["Policies"]}
        return found

    want = {"ExpirationNotification": "Finished", "Expiration": "Pending"}
    statuses = _statuses()
    poll_until = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 120.0) - 30.0))
    while statuses != {by_hours: want, by_days: want} and time.monotonic() < poll_until:
        time.sleep(2)
        statuses = _statuses()
    assert statuses == {by_hours: want, by_days: want}, (
        f"after the notification the policy statuses were {statuses!r}, expected {want!r} each"
    )
    values = {n: ssm.get_parameter(Name=n)["Parameter"]["Value"] for n in (by_hours, by_days)}
    assert values == {by_hours: "lead-time", by_days: "lead-time"}, (
        f"the parameters must outlive their notification; read {values!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
