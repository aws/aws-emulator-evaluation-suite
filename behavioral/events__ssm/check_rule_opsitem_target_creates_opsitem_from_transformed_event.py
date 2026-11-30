"""rule-opsitem-target-creates-opsitem-from-transformed-event."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-opsitem-target-creates-opsitem-from-transformed-event"
GROUP = "event-propagation"
SERVICES = ["events", "ssm"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_CREATE_ONLY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "ssm:CreateOpsItem", "Resource": "*"}],
}


_PROPAGATION = {"FAILED_TO_ASSUME_ROLE", "NO_PERMISSIONS"}


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _items_from(ssm, source: str) -> list[str]:
    """Ids of every OpsItem whose Source is ``source``."""
    ids: list[str] = []
    kw = {"OpsItemFilters": [{"Key": "Source", "Values": [source], "Operator": "Equal"}]}
    while True:
        page = ssm.describe_ops_items(**kw)
        ids.extend(s["OpsItemId"] for s in page.get("OpsItemSummaries", []))
        if not page.get("NextToken"):
            return ids
        kw["NextToken"] = page["NextToken"]


def _delete_items_from(ssm, source: str) -> None:
    for item_id in _items_from(ssm, source):
        try:
            ssm.delete_ops_item(OpsItemId=item_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "OpsItemNotFoundException":
                raise


def _make_dlq(ctx, sqs, rule_arn: str) -> tuple[str, str]:
    """A dead-letter queue the rule's target may write undeliverable events to."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-oitarget-dlq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue")
    )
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


def _dead_letters(sqs, url: str) -> list[dict]:
    """Attributes of the dead letters waiting on ``url``, each deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, MessageAttributeNames=["All"])
    out = []
    for m in got.get("Messages", []):
        out.append({k: v.get("StringValue") for k, v in m.get("MessageAttributes", {}).items()})
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


def _make_role(ctx, iam) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-oitarget-")[:64]
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="create-opsitem", PolicyDocument=json.dumps(_CREATE_ONLY))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="create-opsitem"), "NoSuchEntity"
    ))
    return name, arn


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule whose target is the Systems Manager OpsItem ARN turns a matching custom event into at
    least one OpsItem built from its input transformer: each item's title, severity, category and
    operational data carry the event's values, and each is created by the target's role.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/OpsCenter-automatically-create-OpsItems-2.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-systems-manager-targets.html
    """
    events = ctx.client("events")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    sqs = ctx.client("sqs")

    role_name, role_arn = _make_role(ctx, iam)

    bus = ctx.unique_name("sim2real-xsvc-oitarget-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda b=bus: events.delete_event_bus(Name=b), "ResourceNotFoundException"))

    rule = ctx.unique_name("sim2real-xsvc-oitarget-rule-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, State="ENABLED",
        EventPattern=json.dumps({"source": ["app.inventory"], "detail-type": ["Volume Pressure"]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(
        lambda r=rule, b=bus: events.delete_rule(Name=r, EventBusName=b), "ResourceNotFoundException"
    ))

    dlq_url, dlq_arn = _make_dlq(ctx, sqs, rule_arn)

    item_source = ctx.unique_name("inventory-")[:60]
    reason = ctx.unique_name("volume pressure on host ")
    host = ctx.unique_name("host-")
    template = (
        '{"title": <reason>, "description": "Raised from a matching inventory event.",'
        f' "source": "{item_source}", "severity": "3", "category": "Performance",'
        ' "operationalData": {"host": {"type": "SearchableString", "value": <host>}}}'
    )
    # The OpsItem is created by the service on delivery; this removes whatever it made.
    ctx.on_cleanup(lambda s=item_source: _delete_items_from(ssm, s))
    target_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:opsitem"
    put = events.put_targets(
        Rule=rule, EventBusName=bus,
        Targets=[{
            "Id": "opsitem",
            "Arn": target_arn,
            "RoleArn": role_arn,
            "DeadLetterConfig": {"Arn": dlq_arn},
            "InputTransformer": {
                "InputPathsMap": {"reason": "$.detail.reason", "host": "$.detail.host"},
                "InputTemplate": template,
            },
        }],
    )
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the OpsItem target: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(
        lambda r=rule, b=bus: events.remove_targets(Rule=r, EventBusName=b, Ids=["opsitem"]),
        "ResourceNotFoundException",
    ))

    entry = {
        "EventBusName": bus, "Source": "app.inventory", "DetailType": "Volume Pressure",
        "Detail": json.dumps({"reason": reason, "host": host}),
    }
    # A new role and its policy propagate with no condition to poll, and EventBridge does not retry
    # a failed assume or a denied call: the event is re-sent, until the deadline, only on those codes.
    deadline = time.monotonic() + max(30.0, _time_left(ctx) - 60.0)
    ids: list[str] = []
    last_codes: list[str] = []
    resend = True
    while True:
        if resend:
            sent = events.put_events(Entries=[entry])
            assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"
            resend = False
        ids = _items_from(ssm, item_source)
        if ids:
            break
        codes = [d.get("ERROR_CODE") for d in _dead_letters(sqs, dlq_url)]
        assert all(c in _PROPAGATION for c in codes), (
            f"the OpsItem target dead-lettered the event with {codes!r}"
        )
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no OpsItem with the template's source appeared before the deadline; "
                f"last dead-letter codes were {last_codes!r}"
            )
        if codes:
            last_codes = codes
            resend = True
        time.sleep(2)

    creator = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/"
    for item_id in ids:
        item = ssm.get_ops_item(OpsItemId=item_id)["OpsItem"]
        assert item["Title"] == reason, f"OpsItem title was {item['Title']!r}, expected the event's {reason!r}"
        assert item["Source"] == item_source, f"OpsItem source was {item['Source']!r}"
        assert item.get("Severity") == "3", f"OpsItem severity was {item.get('Severity')!r}, expected '3'"
        assert item.get("Category") == "Performance", f"OpsItem category was {item.get('Category')!r}"
        assert item["Status"] == "Open", f"a new OpsItem's status was {item['Status']!r}, expected 'Open'"
        data = item.get("OperationalData") or {}
        assert data.get("host", {}).get("Value") == host, (
            f"operational data 'host' was {data.get('host')!r}, expected the event's {host!r}"
        )
        assert item.get("CreatedBy", "").startswith(creator), (
            "the OpsItem was not created by a session of the target's role"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
