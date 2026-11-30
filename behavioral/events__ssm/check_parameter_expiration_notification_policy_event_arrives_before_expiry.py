"""parameter-expiration-notification-policy-event-arrives-before-expiry."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parameter-expiration-notification-policy-event-arrives-before-expiry"
GROUP = "eventing"
SERVICES = ["events", "ssm"]

_DETAIL_TYPE = "Parameter Store Policy Action"
_LEAD_S = 120
_DELIVERY_WAIT_S = 1200


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, cap_s: float) -> float:
    """``cap_s`` limited by the time the runner leaves this check, never below a small floor."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(15.0, min(cap_s, left - 45.0))


def _instant(moment: datetime.datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.000Z")


# timing:real-time — schedule: 120 s https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-policies.html
@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:data-plane", "plane:data",
      "dp:api", "timing:real-time")
def run(ctx) -> None:
    """An ExpirationNotification policy of one day before an expiry one day and two minutes away
    sends a Parameter Store Policy Action event once its instant passes, while the parameter lives.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-policies.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-cwe.html
    """
    events = ctx.client("events")
    ssm = ctx.client("ssm")
    sqs = ctx.client("sqs")

    queue_name = ctx.unique_name("sim2real-xsvc-parnot-")
    rule = ctx.unique_name("sim2real-xsvc-parnot-")
    parameter = "/" + ctx.unique_name("sim2real-xsvc-parnot-") + "/rotation-key"

    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    pattern = {"source": ["aws.ssm"], "detail-type": [_DETAIL_TYPE],
               "detail": {"parameter-name": [parameter]}}
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))

    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RuleDelivers",
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["queue"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"queue target refused: {put['FailedEntries']!r}"

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    notify_at = now + datetime.timedelta(seconds=_LEAD_S)
    expires_at = notify_at + datetime.timedelta(days=1)
    policies = [
        {"Type": "Expiration", "Version": "1.0", "Attributes": {"Timestamp": _instant(expires_at)}},
        {"Type": "ExpirationNotification", "Version": "1.0",
         "Attributes": {"Before": "1", "Unit": "Days"}},
    ]
    ssm.put_parameter(Name=parameter, Value="v1", Type="String", Tier="Advanced",
                      Policies=json.dumps(policies), Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=parameter), "ParameterNotFound"))

    stored = ssm.describe_parameters(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": [parameter]}]
    )["Parameters"]
    assert [p["Tier"] for p in stored] == ["Advanced"], f"stored tiers were {stored!r}"
    types = sorted(json.loads(p["PolicyText"])["Type"] for p in stored[0]["Policies"])
    assert types == ["Expiration", "ExpirationNotification"], f"stored policy types {types!r}"

    seen: list[dict] = []
    notice = None
    deadline = time.monotonic() + _bounded(ctx, _DELIVERY_WAIT_S)
    while notice is None:
        batch = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                    WaitTimeSeconds=10).get("Messages", [])
        for message in batch:
            body = json.loads(message["Body"])
            seen.append(body)
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
            if body.get("detail", {}).get("policy-type") == "ExpirationNotification":
                notice = body
        if notice is None:
            assert time.monotonic() < deadline, (
                f"no ExpirationNotification event reached the queue; saw {len(seen)} event(s) "
                f"of policy types {[b.get('detail', {}).get('policy-type') for b in seen]!r}"
            )

    assert notice["source"] == "aws.ssm", f"event source was {notice['source']!r}"
    assert notice["detail-type"] == _DETAIL_TYPE, f"detail-type was {notice['detail-type']!r}"
    assert notice["detail"]["parameter-name"] == parameter, (
        f"event names parameter {notice['detail']['parameter-name']!r}"
    )
    sent_at = datetime.datetime.strptime(notice["time"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=datetime.timezone.utc)
    assert sent_at >= notify_at - datetime.timedelta(seconds=5), (
        f"notification sent at {notice['time']}, before its instant {_instant(notify_at)}"
    )
    assert sent_at < expires_at, f"notification sent at {notice['time']}, after expiry"
    expired = [b for b in seen if b.get("detail", {}).get("policy-type") == "Expiration"]
    assert expired == [], f"{len(expired)} Expiration event(s) arrived a day early"
    value = ssm.get_parameter(Name=parameter)["Parameter"]["Value"]
    assert value == "v1", f"the parameter read {value!r} after its notification, expected 'v1'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
