"""managed-rule-from-event-integration-association-delete-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-rule-from-event-integration-association-delete-rejected"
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
    """EventBridge refuses a customer DeleteRule of the managed rule an AppIntegrations event integration
    association puts on the bus, keeping rule and association, while the customer's own rule there deletes.
    """
    appi = ctx.client("appintegrations")
    connect = ctx.client("connect")
    events = ctx.client("events")
    label = {"sim2real": CHECK}

    bus = ctx.unique_name("sim2real-xsvc-guard-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _drop_bus(events, bus), *_GONE))

    own_rule = ctx.unique_name("sim2real-xsvc-own-")
    events.put_rule(Name=own_rule, EventBusName=bus, EventPattern=json.dumps({"source": [_SOURCE]}),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=own_rule, EventBusName=bus), *_GONE))

    name = ctx.unique_name("sim2real-xsvc-guard-")
    integration_arn = appi.create_event_integration(
        Name=name, EventFilter={"Source": _SOURCE}, EventBridgeBus=bus, Tags=label
    )["EventIntegrationArn"]
    ctx.on_cleanup(_teardown(lambda: appi.delete_event_integration(Name=name), *_GONE))
    assert integration_arn == f"arn:aws:app-integrations:{ctx.region}:{ctx.account}:event-integration/{name}", (
        f"CreateEventIntegration returned an Arn not built from its Region, account and name: {integration_arn!r}"
    )

    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-guard-").lower()[:40],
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
        InstanceId=iid, IntegrationType="EVENT", IntegrationArn=integration_arn, SourceType="CASES", Tags=label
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
    managed = held[0]["EventBridgeRuleName"]
    assert re.fullmatch(_RULE, managed), f"the association names a rule not shaped as ManagedRule-<uuid>: {managed!r}"
    names = _poll(lambda: {r["Name"] for r in _bus_rules(events, bus)}, lambda got: managed in got,
                  "the bus's rules", _budget(ctx, 60.0))
    assert names == {own_rule, managed}, f"the bus holds rules {sorted(names)!r}"

    code, message = _refusal(lambda: events.delete_rule(Name=managed, EventBusName=bus))
    assert (code, message) == (
        "ManagedRuleException",
        f"{managed} is a managed rule. Set 'force' parameter to true to override.",
    ), (
        f"DeleteRule of the managed rule answered {(code, message)!r}"
    )
    rule = events.describe_rule(Name=managed, EventBusName=bus)
    assert (rule["State"], rule.get("ManagedBy")) == ("ENABLED", "app-integrations.amazonaws.com"), (
        f"after the refused delete the managed rule is {(rule['State'], rule.get('ManagedBy'))!r}"
    )
    kept = [a["EventBridgeRuleName"] for a in _associations(appi, name)]
    assert kept == [managed], f"after the refused delete the association names rules {kept!r}"

    events.delete_rule(Name=own_rule, EventBusName=bus)
    code, message = _refusal(lambda: events.describe_rule(Name=own_rule, EventBusName=bus))
    assert (code, message) == (
        "ResourceNotFoundException",
        f"Rule {own_rule} does not exist on EventBus {bus}.",
    ), f"DescribeRule of the deleted customer rule answered {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
