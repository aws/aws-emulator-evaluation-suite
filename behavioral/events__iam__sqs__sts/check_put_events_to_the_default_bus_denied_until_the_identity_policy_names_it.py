"""put-events-to-the-default-bus-denied-until-the-identity-policy-names-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-events-to-the-default-bus-denied-until-the-identity-policy-names-it"
GROUP = "permissions"
SERVICES = ["events", "iam", "sqs", "sts"]

_SESSION = "default-bus-publisher"
_DETAIL_TYPE = "sim2real default bus admission"
# A session token minted moments ago, or a policy just written, is not yet honoured everywhere.
_PROPAGATING = {"AccessDeniedException", "UnrecognizedClientException"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _publish_policy(iam, role: str, bus_arns: list[str]) -> None:
    """Make the role's one inline policy allow events:PutEvents on exactly ``bus_arns``."""
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "events:PutEvents", "Resource": bus_arns}]}
    iam.put_role_policy(RoleName=role, PolicyName="publish", PolicyDocument=json.dumps(doc))


def _publisher(ctx, role_arn: str):
    """An EventBridge client for a session of ``role_arn``, retrying only trust propagation."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            cred = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    return ctx.client("events", creds={
        "aws_access_key_id": cred["AccessKeyId"],
        "aws_secret_access_key": cred["SecretAccessKey"],
        "aws_session_token": cred["SessionToken"],
    })


def _admitted(call):
    """``call()`` once a new session and identity policy are in effect; waits only through those."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATING or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call()`` raises; a success raises instead."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _drain(sqs, url: str) -> list[dict]:
    """Every event body the queue hands out in one short poll, deleted once read."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get(
        "Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in msgs]


def _arrival(sqs, url: str, event_id: str, budget_s: float = 120.0):
    """``(seconds, event)`` until the event with ``event_id`` reaches the queue."""
    start = time.monotonic()
    while True:
        for body in _drain(sqs, url):
            if body.get("id") == event_id:
                return time.monotonic() - start, body
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"event {event_id!r} did not reach the queue in {budget_s}s")
        time.sleep(1)


def _absent_for(sqs, url: str, latency_s: float) -> list[dict]:
    """Every event the queue delivers over ``max(10 s, 3 * latency_s)``."""
    deadline = time.monotonic() + max(10.0, 3 * latency_s)
    seen: list[dict] = []
    while True:
        seen.extend(_drain(sqs, url))
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


def _entry(source: str, leg: str, bus: str | None = None) -> dict:
    entry = {"Source": source, "DetailType": _DETAIL_TYPE, "Detail": json.dumps({"leg": leg})}
    if bus:
        entry["EventBusName"] = bus
    return entry


@tags("axis:rejection", "cap:c7", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A session whose identity policy allows events:PutEvents only on a custom bus is refused on
    the default bus; once the policy names the default bus, the default bus accepts and routes it.
    """
    events, iam, sqs = ctx.client("events"), ctx.client("iam"), ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    source = f"sim2real.{ctx.unique_name('admit')}"
    pattern = json.dumps({"source": [source], "detail-type": [_DETAIL_TYPE]})

    queue = ctx.unique_name("sim2real-xsvc-defbus")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    bus = ctx.unique_name("sim2real-xsvc-pubbus")
    bus_arn = events.create_event_bus(Name=bus, Tags=tag)["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    partition = bus_arn.split(":")[1]
    default_arn = f"arn:{partition}:events:{ctx.region}:{ctx.account}:event-bus/default"

    rule = ctx.unique_name("sim2real-xsvc-defrule")
    rule_arns = {}
    for name, on_bus in ((rule, "default"), (rule, bus)):
        rule_arns[on_bus] = events.put_rule(Name=name, EventBusName=on_bus, EventPattern=pattern,
                                            Tags=tag)["RuleArn"]
        ctx.on_cleanup(_teardown(lambda n=name, b=on_bus: events.delete_rule(Name=n, EventBusName=b),
                                 "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": sorted(rule_arns.values())}}}]})})
    for on_bus in ("default", bus):
        put = events.put_targets(Rule=rule, EventBusName=on_bus,
                                 Targets=[{"Id": "queue", "Arn": queue_arn}])
        assert put["FailedEntryCount"] == 0, f"PutTargets on {on_bus!r} failed: {put['FailedEntries']!r}"
        ctx.on_cleanup(_teardown(
            lambda b=on_bus: events.remove_targets(Rule=rule, EventBusName=b, Ids=["queue"]),
            "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-defpub")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _publish_policy(iam, role, [bus_arn])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="publish"),
                             "NoSuchEntity"))
    publisher = _publisher(ctx, role_arn)

    control = _admitted(lambda: publisher.put_events(Entries=[_entry(source, "custom", bus)]))
    assert control["FailedEntryCount"] == 0, f"PutEvents to the allowed bus failed: {control!r}"
    latency, delivered = _arrival(sqs, url, control["Entries"][0]["EventId"])
    assert delivered["detail"] == {"leg": "custom"}, (
        f"the custom-bus event arrived with detail {delivered['detail']!r}"
    )

    got = _refused(lambda: publisher.put_events(Entries=[_entry(source, "denied")]))
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"
    assert got == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: events:PutEvents on resource: "
        f"{default_arn} because no identity-based policy allows the events:PutEvents action",
    ), f"PutEvents with no EventBusName outside the policy gave {got!r}"
    leaked = [e for e in _absent_for(sqs, url, latency) if e.get("detail") == {"leg": "denied"}]
    assert leaked == [], f"{len(leaked)} event(s) reached the default-bus rule after the refusal: {leaked!r}"

    _publish_policy(iam, role, [bus_arn, default_arn])
    accepted = _admitted(lambda: publisher.put_events(Entries=[_entry(source, "default")]))
    assert accepted["FailedEntryCount"] == 0, f"PutEvents to the default bus failed: {accepted!r}"
    event_id = accepted["Entries"][0]["EventId"]
    _, routed = _arrival(sqs, url, event_id)
    assert (routed["source"], routed["detail-type"], routed["detail"]) == (
        source, _DETAIL_TYPE, {"leg": "default"},
    ), f"the default-bus event arrived as {routed!r}"
    assert (routed["account"], routed["region"]) == (ctx.account, ctx.region), (
        f"the default-bus event names account/region of shape {len(routed['account'])}/"
        f"{routed['region']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
