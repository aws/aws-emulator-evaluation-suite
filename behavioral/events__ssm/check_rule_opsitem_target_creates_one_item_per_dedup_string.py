"""rule-opsitem-target-creates-one-item-per-dedup-string."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-opsitem-target-creates-one-item-per-dedup-string"
GROUP = "opsitem-target"
SERVICES = ["events", "ssm"]

_SOURCE = "com.example.inventory"
_DETAIL_TYPE = "Stock Level Alarm"
_OPSITEM_ID = re.compile(r"^oi-[0-9a-f]{12}$")
_DESCRIPTION = "Raised from an inventory stock event."
_PROPAGATING = {"FAILED_TO_ASSUME_ROLE", "NO_PERMISSIONS"}
_TEMPLATE = (
    '{"title": <title>, "description": "' + _DESCRIPTION + '",'
    ' "category": "Availability", "severity": "3", "source": "com.example.inventory",'
    ' "operationalData": {"/aws/dedup": {"type": "SearchableString", "value": <dedup>},'
    ' "ticket": {"type": "SearchableString", "value": <ticket>}}}'
)


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _items(ssm, title: str) -> list:
    """Summaries of every OpsItem whose title is exactly ``title``, across pages."""
    found, token = [], None
    while True:
        kwargs = {"OpsItemFilters": [{"Key": "Title", "Operator": "Equal", "Values": [title]}]}
        if token:
            kwargs["NextToken"] = token
        page = ssm.describe_ops_items(**kwargs)
        found += [s for s in page["OpsItemSummaries"] if s["Title"] == title]
        token = page.get("NextToken")
        if not token:
            return found


def _delete_titled(ssm, titles: list) -> None:
    """Delete every OpsItem carrying one of this check's titles; the delete completes in the
    background within minutes and is idempotent, so it is issued once per item."""
    for oid in [s["OpsItemId"] for t in titles for s in _items(ssm, t)]:
        _teardown(lambda o=oid: ssm.delete_ops_item(OpsItemId=o), "OpsItemNotFoundException")()


def _event(bus: str, title: str, ticket: str, dedup: str) -> dict:
    detail = {"summary": title, "ticket": ticket, "dedup": json.dumps({"dedupString": dedup})}
    return {"EventBusName": bus, "Source": _SOURCE, "DetailType": _DETAIL_TYPE,
            "Detail": json.dumps(detail)}


def _deliver(ctx, ev, sqs, ssm, dlq: str, entries: list, titles: list) -> dict:
    """Send ``entries`` until an OpsItem is listed for every title in ``titles``; return the
    listing that showed them, by title.

    A new role and its policy take a few seconds to reach STS and IAM, and EventBridge
    dead-letters those attempts without a retry; those two codes resend, any other fails.
    """
    deadline = time.monotonic() + max(60.0, min(300.0, _time_left(ctx) - 90.0))
    sends, resend = 0, True
    while True:
        if resend:
            sent = ev.put_events(Entries=entries)
            assert sent["FailedEntryCount"] == 0, f"PutEvents refused: {sent['Entries']!r}"
            sends, resend = sends + 1, False
        listed = {t: _items(ssm, t) for t in titles}
        if all(listed.values()):
            return listed
        for msg in sqs.receive_message(QueueUrl=dlq, MessageAttributeNames=["All"],
                                       MaxNumberOfMessages=10).get("Messages", []):
            sqs.delete_message(QueueUrl=dlq, ReceiptHandle=msg["ReceiptHandle"])
            code = msg.get("MessageAttributes", {}).get("ERROR_CODE", {}).get("StringValue")
            assert code in _PROPAGATING, (
                f"EventBridge dead-lettered the OpsItem creation with {code!r}")
            resend = True
        if time.monotonic() > deadline:
            raise AssertionError(f"no OpsItem appeared for every event after {sends} send(s)")
        time.sleep(2)


@tags("axis:happy-path", "cap:c7", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A rule's OpsItem target turns a matching event into an OpsItem carrying the transformed
    title, severity and operational data, and a repeat of its dedup string creates no second item.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/OpsCenter-automatically-create-OpsItems-2.html
    """
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    ev = ctx.client("events")
    sqs = ctx.client("sqs")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    region, account = ctx.region, ctx.account
    tag = [{"Key": "sim2real", "Value": "xsvc"}]

    role = ctx.unique_name("sim2real-xsvc-opsrole-")
    bus = ctx.unique_name("sim2real-xsvc-opsbus-")
    rule = ctx.unique_name("sim2real-xsvc-opsrule-")
    first_title = f"Low stock {uuid.uuid4().hex}"
    twin_title = f"Low stock {uuid.uuid4().hex}"
    first_ticket, repeat_ticket = uuid.uuid4().hex, uuid.uuid4().hex
    first_dedup, twin_dedup = uuid.uuid4().hex, uuid.uuid4().hex

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="raise-opsitem", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "ssm:CreateOpsItem",
            "Resource": f"arn:{partition}:ssm:{region}:{account}:opsitem/*"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="raise-opsitem"), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _delete_titled(ssm, [first_title, twin_title]))

    ev.create_event_bus(Name=bus, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule_arn = ev.put_rule(Name=rule, EventBusName=bus, Tags=tag, EventPattern=json.dumps(
        {"source": [_SOURCE], "detail-type": [_DETAIL_TYPE]}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))

    dlq = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-opsdlq-"),
                           tags={"sim2real": "xsvc"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    dlq_arn = sqs.get_queue_attributes(
        QueueUrl=dlq, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=dlq, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": dlq_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})

    put = ev.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "opsitem",
        "Arn": f"arn:{partition}:ssm:{region}:{account}:opsitem",
        "RoleArn": role_arn,
        "DeadLetterConfig": {"Arn": dlq_arn},
        "InputTransformer": {
            "InputPathsMap": {"title": "$.detail.summary", "ticket": "$.detail.ticket",
                              "dedup": "$.detail.dedup"},
            "InputTemplate": _TEMPLATE,
        },
    }])
    ctx.on_cleanup(_teardown(
        lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=["opsitem"]),
        "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"the OpsItem target was refused: {put['FailedEntries']!r}"

    created = _deliver(ctx, ev, sqs, ssm, dlq,
                       [_event(bus, first_title, first_ticket, first_dedup)],
                       [first_title])[first_title]
    assert len(created) == 1, f"one event made {len(created)} OpsItems titled with its summary"
    item_id = created[0]["OpsItemId"]
    assert _OPSITEM_ID.match(item_id), f"the listed OpsItem id is not oi- and 12 hex ({len(item_id)} chars)"
    item = ssm.get_ops_item(OpsItemId=item_id)["OpsItem"]
    assert item["Title"] == first_title, f"title was {item['Title']!r}"
    assert item["Source"] == _SOURCE, f"source was {item['Source']!r}"
    assert item["Severity"] == "3", f"severity was {item.get('Severity')!r}"
    assert item["Category"] == "Availability", f"category was {item.get('Category')!r}"
    assert item.get("Description") == _DESCRIPTION, f"description was {item.get('Description')!r}"
    assert item["Status"] == "Open", f"a new OpsItem was {item['Status']!r}, expected Open"
    ticket = item["OperationalData"].get("ticket", {}).get("Value")
    assert ticket == first_ticket, f"operational data ticket was {ticket!r}, expected {first_ticket!r}"
    dedup = item["OperationalData"].get("/aws/dedup", {}).get("Value")
    assert dedup is not None and json.loads(dedup) == {"dedupString": first_dedup}, (
        f"operational data /aws/dedup was {dedup!r}, expected the event's dedup string")

    # The repeat reuses the first dedup string; its twin, sent in the same call, uses a fresh one
    # through the same target, so the twin's latency bounds how long a second item could take.
    began = time.monotonic()
    twin = _deliver(ctx, ev, sqs, ssm, dlq,
                    [_event(bus, first_title, repeat_ticket, first_dedup),
                     _event(bus, twin_title, repeat_ticket, twin_dedup)],
                    [twin_title])[twin_title]
    latency = time.monotonic() - began
    assert len(twin) == 1, f"the twin event made {len(twin)} OpsItems, expected 1"
    # The listing is eventually consistent, so every id any read shows is collected.
    ids = set()
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while True:
        ids |= {s["OpsItemId"] for s in _items(ssm, first_title)}
        if len(ids) > 1 or time.monotonic() >= hold_until:
            break
        time.sleep(2)
    assert ids <= {item["OpsItemId"]}, (
        f"the repeated dedup string produced {len(ids - {item['OpsItemId']})} further OpsItem(s)")
    kept = ssm.get_ops_item(OpsItemId=item["OpsItemId"])["OpsItem"]
    kept_ticket = kept["OperationalData"].get("ticket", {}).get("Value")
    assert kept_ticket == first_ticket, (
        f"the deduplicated repeat rewrote the ticket to {kept_ticket!r}, expected {first_ticket!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
