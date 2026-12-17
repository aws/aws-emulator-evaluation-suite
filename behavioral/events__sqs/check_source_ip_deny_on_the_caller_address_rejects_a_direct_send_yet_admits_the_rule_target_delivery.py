"""source-ip-deny-on-the-caller-address-rejects-a-direct-send-yet-admits-the-rule-target-delivery."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "source-ip-deny-on-the-caller-address-rejects-a-direct-send-yet-admits-the-rule-target-delivery"
GROUP = "access-policy"
SERVICES = ["events", "sqs"]

_TRIES = 10
_GONE_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_SOURCE = "sim2real.addressdeny"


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


def _queue_policy(partition, account, queue_arn, rule_arn, deny_cidrs):
    stmts = [{
        "Sid": "RuleTargetSends", "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
    }]
    if deny_cidrs:
        stmts.append({
            "Sid": "RefuseCallerAddress", "Effect": "Deny",
            "Principal": {"AWS": f"arn:{partition}:iam::{account}:root",
                          "Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"IpAddress": {"aws:SourceIp": deny_cidrs}},
        })
    return json.dumps({"Version": "2012-10-17", "Statement": stmts})


def _direct_until(sqs, url, stem, refused):
    """Direct sends until the policy written last is enforced: ``(body, error, accepted)``."""
    taken = []
    for n in range(_TRIES):
        body = f"{stem}-{n}"
        try:
            sqs.send_message(QueueUrl=url, MessageBody=body)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            if refused:
                return body, exc, taken
        else:
            taken.append(body)
            if not refused:
                return body, None, taken
        # A queue policy write is enforced after a short spread; back off, bounded.
        time.sleep(min(2 ** n, 10))
    raise AssertionError(
        f"{_TRIES} direct sends never saw the queue {'refuse' if refused else 'accept'} them; "
        f"accepted {taken!r}"
    )


def _collect_until(sqs, url, wanted, budget_s=90.0):
    """Receive and delete until a body satisfying ``wanted`` arrives; return every body read."""
    bodies = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for m in batch.get("Messages", []):
            bodies.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if any(wanted(b) for b in bodies):
            return bodies
    raise AssertionError(f"nothing wanted arrived within {budget_s:.0f}s; read {bodies!r}")


def _event_marker(body):
    try:
        return json.loads(body).get("detail", {}).get("marker")
    except ValueError:
        return None


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """EventBridge sends to an SQS target from its own address: a queue policy denying the caller's
    address refuses the caller's direct SendMessage, yet the caller's PutEvents reaches the queue.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    me = ctx.client("sts").get_caller_identity()["Arn"]
    partition = me.split(":")[1]
    caller_cidrs = ctx.ingress_cidrs()
    marker = uuid.uuid4().hex

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-evip-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE_QUEUE))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    bus = ctx.unique_name("sim2real-xsvc-evip-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-xsvc-evip-rule-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, EventPattern=json.dumps({"source": [_SOURCE]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))

    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": _queue_policy(partition, ctx.account, queue_arn, rule_arn, caller_cidrs)})
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "q", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the queue: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["q"]),
        "ResourceNotFoundException"))

    refused_body, err, early = _direct_until(sqs, url, f"{marker}-direct", refused=True)
    code, msg = err.response["Error"]["Code"], err.response["Error"]["Message"]
    assert code == "AccessDenied", f"the caller's direct send got {(code, msg)!r}, expected AccessDenied"
    # The principal and queue ARNs in the message are run-specific; only their shape is read.
    assert msg.startswith("User: arn:") and msg.endswith(
        " with an explicit deny in a resource-based policy"), (
        f"the caller's direct send was not refused by a resource-based explicit deny: {msg!r}")
    assert " is not authorized to perform: sqs:sendmessage on resource: arn:" in msg, (
        f"the caller's direct send was not refused for sqs:sendmessage on a queue: {msg!r}")

    sent = events.put_events(Entries=[{
        "EventBusName": bus, "Source": _SOURCE, "DetailType": "address-deny",
        "Detail": json.dumps({"marker": marker}),
    }])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused the entry: {sent['Entries']!r}"
    bodies = _collect_until(sqs, url, lambda b: _event_marker(b) == marker)
    delivered = [b for b in bodies if _event_marker(b) == marker]
    assert len(delivered) == 1, f"expected one delivered event carrying the marker: {bodies!r}"
    event = json.loads(delivered[0])
    assert (event["source"], event["detail-type"]) == (_SOURCE, "address-deny"), (
        f"the delivered event reads source/detail-type {event.get('source')!r}/"
        f"{event.get('detail-type')!r}"
    )
    strays = [b for b in bodies if b not in delivered and b not in early]
    assert strays == [], f"the queue held bodies nobody sent through an open path: {strays!r}"
    assert refused_body not in bodies, f"the refused direct body {refused_body!r} was delivered"

    # Only the address deny is lifted; the identical direct send is then accepted.
    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": _queue_policy(partition, ctx.account, queue_arn, rule_arn, [])})
    accepted, _, _ = _direct_until(sqs, url, f"{marker}-after", refused=False)
    _collect_until(sqs, url, lambda b: b == accepted)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
