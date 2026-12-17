"""rule-targets-named-by-cloudcontrol-log-group-arn-receive-only-their-events."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-targets-named-by-cloudcontrol-log-group-arn-receive-only-their-events"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "events", "logs"]

_LOG_TYPE = "AWS::Logs::LogGroup"
_LOG_GONE = "ResourceNotFoundException"
_EVENTS_GONE = "ResourceNotFoundException"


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


def _until(read, what: str, budget_s: float):
    """Poll ``read`` every 2 s until it returns something truthy; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(2)


def _log_group_by_cloudcontrol(ctx, cc, logs, name: str) -> str:
    """Create log group ``name`` through Cloud Control and return the Arn its GetResource reports."""
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=name), _LOG_GONE))
    started = cc.create_resource(TypeName=_LOG_TYPE, DesiredState=json.dumps({
        "LogGroupName": name, "RetentionInDays": 1,
        "Tags": [{"Key": "sim2real", "Value": name}]}))["ProgressEvent"]

    def settled():
        event = cc.get_resource_request_status(
            RequestToken=started["RequestToken"])["ProgressEvent"]
        return event if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS") else None

    event = _until(settled, f"the create of {name}", 120.0)
    assert (event["OperationStatus"], event.get("Identifier")) == ("SUCCESS", name), (
        f"Cloud Control create of {name} ended {event!r}")
    described = cc.get_resource(TypeName=_LOG_TYPE, Identifier=name)["ResourceDescription"]
    arn = json.loads(described["Properties"])["Arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:logs:{re.escape(ctx.region)}:{ctx.account}:log-group:"
        rf"{re.escape(name)}:\*", arn), f"GetResource reports the log group's Arn as {arn!r}"
    native = [g["arn"] for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
              if g["logGroupName"] == name]
    assert native == [arn], f"CloudWatch Logs reads {name} at {native!r}, Cloud Control {arn!r}"
    return arn


def _allow_rule(ctx, logs, group_arn: str, rule_arn: str) -> None:
    """Let EventBridge write the rule's events into the one log group, before anything is sent."""
    resource = group_arn[:-2]
    document = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": ["events.amazonaws.com", "delivery.logs.amazonaws.com"]},
        "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": group_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
    }]}
    put = logs.put_resource_policy(resourceArn=resource,
                                   policyDocument=json.dumps(document))
    ctx.on_cleanup(_teardown(lambda rev=put["revisionId"]: logs.delete_resource_policy(
        resourceArn=resource, expectedRevisionId=rev), _LOG_GONE))


def _nonces(logs, name: str) -> set:
    """The ``nonce`` of every event EventBridge has written into log group ``name``."""
    seen = set()
    pages = logs.get_paginator("filter_log_events").paginate(logGroupName=name)
    for page in pages:
        for line in page["events"]:
            seen.add(json.loads(line["message"]).get("detail", {}).get("nonce"))
    return seen


def _send(events, bus: str, source: str, nonce: str) -> None:
    """Put one event on ``bus`` and require EventBridge to accept it."""
    answer = events.put_events(Entries=[{
        "EventBusName": bus, "Source": source, "DetailType": "sim2real-probe",
        "Detail": json.dumps({"nonce": nonce})}])
    assert answer["FailedEntryCount"] == 0, f"PutEvents refused the entry: {answer['Entries']!r}"


@tags("axis:negative-delivery", "cap:c1", "concern:eventing", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The log group Arn Cloud Control's GetResource reports routes EventBridge deliveries: each
    rule's events reach the log group named by its own target Arn, and never its twin's.
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    events = ctx.client("events")

    first = ctx.unique_name("/aws/events/sim2real-xsvc-cca-")
    second = ctx.unique_name("/aws/events/sim2real-xsvc-ccb-")
    first_arn = _log_group_by_cloudcontrol(ctx, cc, logs, first)
    second_arn = _log_group_by_cloudcontrol(ctx, cc, logs, second)

    bus = ctx.unique_name("sim2real-xsvc-ccbus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": bus}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), _EVENTS_GONE))
    sources = {first: f"sim2real.first.{uuid.uuid4().hex[:8]}",
               second: f"sim2real.second.{uuid.uuid4().hex[:8]}"}
    for group, arn in ((first, first_arn), (second, second_arn)):
        rule = ctx.unique_name("sim2real-xsvc-ccrule-")
        rule_arn = events.put_rule(
            Name=rule, EventBusName=bus, EventPattern=json.dumps({"source": [sources[group]]}),
            Tags=[{"Key": "sim2real", "Value": rule}])["RuleArn"]
        ctx.on_cleanup(_teardown(
            lambda r=rule: events.delete_rule(Name=r, EventBusName=bus), _EVENTS_GONE))
        _allow_rule(ctx, logs, arn, rule_arn)
        added = events.put_targets(Rule=rule, EventBusName=bus,
                                   Targets=[{"Id": "log-group", "Arn": arn}])
        ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(
            Rule=r, EventBusName=bus, Ids=["log-group"]), _EVENTS_GONE))
        assert added["FailedEntryCount"] == 0, f"PutTargets refused {arn!r}: {added!r}"
        listed = events.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]
        assert [t["Arn"] for t in listed] == [arn], f"rule {rule} targets {listed!r}"

    left = ctx.time_left()
    budget = 180.0 if left is None else max(30.0, min(180.0, left / 3))

    # Only the first rule matches: its log group receives the event, the second stays empty.
    nonce = uuid.uuid4().hex
    _send(events, bus, sources[first], nonce)
    start = time.monotonic()
    _until(lambda: nonce in _nonces(logs, first), f"delivery of {nonce} to {first}", budget)
    window = max(10.0, 3 * (time.monotonic() - start))
    deadline = time.monotonic() + window
    stray: set = set()
    while time.monotonic() < deadline:
        stray |= _nonces(logs, second)
        time.sleep(2)
    assert stray == set(), f"the second log group received events of the first rule: {stray!r}"

    # The second rule's own event reaches the second log group by the Arn Cloud Control reported.
    other = uuid.uuid4().hex
    _send(events, bus, sources[second], other)
    _until(lambda: other in _nonces(logs, second), f"delivery of {other} to {second}", budget)
    held = _nonces(logs, second)
    assert held == {other}, f"the second log group holds {held!r}, only {other!r} was routed there"
    reached = _nonces(logs, first)
    assert other not in reached, f"the second rule's event reached the first group: {reached!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
