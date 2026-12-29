"""delete-event-integration-associated-with-connect-instance-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-event-integration-associated-with-connect-instance-rejected"
GROUP = "associations"
SERVICES = ["appintegrations", "connect", "events"]

_GONE = ("ResourceNotFoundException",)
_SOURCE = "aws.cases"
_UUID = r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"
_RULE = rf"ManagedRule-{_UUID}"


def _teardown(undo, *not_found):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {result!r}")


def _budget(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


def _instance_ready(connect, iid, budget_s):
    """Read the instance until it leaves CREATION_IN_PROGRESS and return that status."""
    stop = time.monotonic() + budget_s
    while True:
        status = connect.describe_instance(InstanceId=iid)["Instance"]["InstanceStatus"]
        if status != "CREATION_IN_PROGRESS":
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"instance still CREATION_IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)


def _drop_instance(connect, iid, budget_s=300.0):
    """DeleteInstance, then read until the instance is reported missing."""
    connect.delete_instance(InstanceId=iid)
    stop = time.monotonic() + budget_s
    while True:
        try:
            connect.describe_instance(InstanceId=iid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE:
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"instance still readable {budget_s:.0f}s after DeleteInstance")
        time.sleep(2)


def _bus_rules(events, bus):
    rules = []
    for page in events.get_paginator("list_rules").paginate(EventBusName=bus):
        rules.extend(page["Rules"])
    return rules


def _drop_bus(events, bus, budget_s=120.0):
    """Delete the bus once the managed rule its association made has been removed."""
    stop = time.monotonic() + budget_s
    while _bus_rules(events, bus):
        if time.monotonic() > stop:
            raise AssertionError(f"bus {bus} still holds rules {budget_s:.0f}s into its teardown")
        time.sleep(2)
    events.delete_event_bus(Name=bus)


def _associations(appi, name):
    found = []
    for page in appi.get_paginator("list_event_integration_associations").paginate(EventIntegrationName=name):
        found.extend(page["EventIntegrationAssociations"])
    return found


def _poll(read, settled, what, budget_s):
    """Call ``read`` until ``settled`` holds for its answer, and return that answer."""
    stop = time.monotonic() + budget_s
    while True:
        got = read()
        if settled(got):
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not settle in {budget_s:.0f}s; last read {got!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Connect EVENT association puts a managed rule for the integration's source on its bus and
    makes DeleteEventIntegration refused; dropping the association removes the rule and the delete succeeds.
    """
    appi = ctx.client("appintegrations")
    connect = ctx.client("connect")
    events = ctx.client("events")
    label = {"sim2real": CHECK}

    bus = ctx.unique_name("sim2real-xsvc-cases-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _drop_bus(events, bus), *_GONE))

    name = ctx.unique_name("sim2real-xsvc-feed-")
    integration_arn = appi.create_event_integration(
        Name=name,
        Description="case events for a Connect instance",
        EventFilter={"Source": _SOURCE},
        EventBridgeBus=bus,
        Tags=label,
    )["EventIntegrationArn"]
    ctx.on_cleanup(_teardown(lambda: appi.delete_event_integration(Name=name), *_GONE))
    assert integration_arn == f"arn:aws:app-integrations:{ctx.region}:{ctx.account}:event-integration/{name}", (
        f"CreateEventIntegration returned an Arn not built from its Region, account and name: {integration_arn!r}"
    )
    assert _bus_rules(events, bus) == [], "the bus holds a rule before any association exists"

    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-feed-").lower()[:40],
        InboundCallsEnabled=False,
        OutboundCallsEnabled=False,
        Tags=label,
    )
    iid = made["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_instance(connect, iid), *_GONE))
    assert re.fullmatch(_UUID, iid), f"CreateInstance returned an Id not shaped as a UUID: {iid!r}"
    status = _instance_ready(connect, iid, _budget(ctx, 600.0))
    assert status == "ACTIVE", f"the Connect instance settled in {status!r}, expected 'ACTIVE'"

    assoc_id = connect.create_integration_association(
        InstanceId=iid,
        IntegrationType="EVENT",
        IntegrationArn=integration_arn,
        SourceType="CASES",
        Tags=label,
    )["IntegrationAssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: connect.delete_integration_association(InstanceId=iid, IntegrationAssociationId=assoc_id),
            *_GONE,
        )
    )
    assert re.fullmatch(_UUID, assoc_id), f"the integration association id is not shaped as a UUID: {assoc_id!r}"

    held = _poll(lambda: _associations(appi, name), bool, "the event integration's associations",
                 _budget(ctx, 60.0))
    assert [(a["ClientId"], a["ClientAssociationMetadata"].get("instanceId")) for a in held] == [
        ("connect.amazonaws.com", iid)
    ], f"the event integration lists associations {held!r}"
    rule_name = held[0]["EventBridgeRuleName"]
    assert re.fullmatch(_RULE, rule_name), f"the association names a rule not shaped as ManagedRule-<uuid>: {rule_name!r}"

    rules = _poll(lambda: _bus_rules(events, bus), bool, "the bus's rules", _budget(ctx, 60.0))
    assert [r["Name"] for r in rules] == [rule_name], (
        f"the bus holds rules {[r['Name'] for r in rules]!r}, expected only {rule_name!r}"
    )
    rule = rules[0]
    assert json.loads(rule["EventPattern"]) == {"source": [_SOURCE]}, (
        f"the managed rule matches {rule['EventPattern']!r}, not the integration's source"
    )
    assert (rule["State"], rule.get("ManagedBy")) == ("ENABLED", "app-integrations.amazonaws.com"), (
        f"the managed rule is {(rule['State'], rule.get('ManagedBy'))!r}"
    )

    code, message = _refusal(lambda: appi.delete_event_integration(Name=name))
    assert (code, message) == (
        "InvalidRequestException",
        f"Failed to delete EventIntegration with name: {name}. "
        "An EventIntegration with EventIntegrationAssociations cannot be deleted.",
    ), f"DeleteEventIntegration of an associated integration answered {(code, message)!r}"
    kept = appi.get_event_integration(Name=name)
    assert (kept["EventBridgeBus"], kept["EventFilter"]) == (bus, {"Source": _SOURCE}), (
        f"the refused delete left the integration as {(kept['EventBridgeBus'], kept['EventFilter'])!r}"
    )
    assert [r["Name"] for r in _bus_rules(events, bus)] == [rule_name], "the refused delete removed the managed rule"

    connect.delete_integration_association(InstanceId=iid, IntegrationAssociationId=assoc_id)
    _poll(lambda: _associations(appi, name), lambda got: got == [], "the event integration's associations",
          _budget(ctx, 120.0))
    _poll(lambda: _bus_rules(events, bus), lambda got: got == [], "the bus's rules", _budget(ctx, 120.0))

    appi.delete_event_integration(Name=name)
    code, message = _refusal(lambda: appi.get_event_integration(Name=name))
    assert (code, message) == (
        "ResourceNotFoundException",
        f"Could not find EventIntegration with name: {name}.",
    ), f"GetEventIntegration after the delete answered {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
