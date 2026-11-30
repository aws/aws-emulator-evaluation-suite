"""disabled-rule-starts-no-execution-until-enabled-while-its-enabled-twin-does."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'disabled-rule-starts-no-execution-until-enabled-while-its-enabled-twin-does'
GROUP = 'rule-state'
SERVICES = ['events', 'stepfunctions']

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_PASS_DEFINITION = json.dumps(
    {"StartAt": "Hold", "States": {"Hold": {"Type": "Pass", "End": True}}}
)


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(iam, name: str, principal: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    return iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=_TAG)["Role"]["Arn"]


def _drop_role(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _create_machine(sfn, name: str, role_arn: str) -> str:
    """Create a one-Pass-state machine, retrying while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=_PASS_DEFINITION, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 15.0)
    raise AssertionError("unreachable")


def _delete_machine(sfn, arn: str) -> None:
    """Delete ``arn`` and wait until it is gone or DELETING, after which no execution starts."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for _ in range(20):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(3)
    raise AssertionError("state machine still ACTIVE 60s after its delete")


def _inputs(sfn, arn: str) -> list[dict]:
    """The parsed input of every execution of ``arn``."""
    out = []
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=arn):
        for ex in page["executions"]:
            desc = sfn.describe_execution(executionArn=ex["executionArn"])
            out.append(json.loads(desc["input"]))
    return out


def _wait_for(sfn, arn: str, count: int, budget_s: float = 120.0) -> tuple[float, list[dict]]:
    start = time.monotonic()
    while True:
        got = _inputs(sfn, arn)
        if len(got) >= count:
            return time.monotonic() - start, got
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"{len(got)} execution(s) started within {budget_s}s, wanted {count}")
        time.sleep(3)


def _hold(sfn, arns: list[str], window_s: float) -> dict[str, int]:
    """Execution counts per machine after watching them for ``window_s`` seconds."""
    deadline = time.monotonic() + window_s
    while True:
        counts = {a: len(_inputs(sfn, a)) for a in arns}
        if time.monotonic() >= deadline:
            return counts
        time.sleep(4)


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:eventing", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A DISABLED rule starts no execution for an event its ENABLED twin delivers, and once
    enabled it starts its state machine for the next matching event.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    events = ctx.client("events")

    names = [ctx.unique_name(p) for p in ("sim2real-xsvc-on-", "sim2real-xsvc-off-")]
    machine_arns = [f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{n}" for n in names]

    events_role = ctx.unique_name("sim2real-xsvc-evrole-")
    events_role_arn = _make_role(iam, events_role, "events.amazonaws.com")
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, events_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=events_role, PolicyName="start-own-machines",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine_arns}]}),
    )
    sm_role = ctx.unique_name("sim2real-xsvc-smrole-")
    sm_role_arn = _make_role(iam, sm_role, "states.amazonaws.com")
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, sm_role), "NoSuchEntity"))

    arns = []
    for name in names:
        arn = _create_machine(sfn, name, sm_role_arn)
        ctx.on_cleanup(_teardown(lambda a=arn: _delete_machine(sfn, a), "StateMachineDoesNotExist"))
        arns.append(arn)
    assert arns == machine_arns, f"state machine ARNs did not take the documented form: {arns!r}"

    # fixed-wait: no API reports when EventBridge can assume a new role; an event sent before
    # then fails its delivery, so the roles get time to propagate before anything is sent.
    time.sleep(30)

    bus = ctx.unique_name("sim2real-xsvc-bus-")
    events.create_event_bus(Name=bus, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    on_arn, off_arn = arns

    source = "sim2real.inventory"
    pattern = json.dumps({"source": [source], "detail-type": ["StockAdjusted"]})
    rules = {}
    for label, arn, state in (("on", on_arn, "ENABLED"), ("off", off_arn, "DISABLED")):
        rule = ctx.unique_name(f"sim2real-xsvc-r{label}-")
        events.put_rule(Name=rule, EventBusName=bus, EventPattern=pattern, State=state, Tags=_TAG)
        ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r, EventBusName=bus),
                                 "ResourceNotFoundException"))
        put = events.put_targets(Rule=rule, EventBusName=bus,
                                 Targets=[{"Id": "machine", "Arn": arn, "RoleArn": events_role_arn}])
        ctx.on_cleanup(_teardown(
            lambda r=rule: events.remove_targets(Rule=r, EventBusName=bus, Ids=["machine"]),
            "ResourceNotFoundException"))
        assert put["FailedEntryCount"] == 0, f"PutTargets refused the target: {put['FailedEntries']!r}"
        rules[label] = rule

    state = events.describe_rule(Name=rules["off"], EventBusName=bus)["State"]
    assert state == "DISABLED", f"the rule created DISABLED describes as {state!r}"

    def send(n: int) -> str:
        out = events.put_events(Entries=[{"EventBusName": bus, "Source": source,
                                          "DetailType": "StockAdjusted",
                                          "Detail": json.dumps({"batch": n})}])
        assert out["FailedEntryCount"] == 0, f"PutEvents refused the entry: {out['Entries']!r}"
        return out["Entries"][0]["EventId"]

    held_id = send(0)
    latency, on_inputs = _wait_for(sfn, on_arn, 1)
    assert on_inputs[0]["id"] == held_id, "the enabled twin's execution input is not the sent event"
    counts = _hold(sfn, [on_arn, off_arn], max(10.0, 3 * latency))
    assert counts == {on_arn: 1, off_arn: 0}, (
        f"while one rule was DISABLED executions were on={counts[on_arn]} off={counts[off_arn]}; "
        "expected on=1 off=0"
    )

    events.enable_rule(Name=rules["off"], EventBusName=bus)
    state = events.describe_rule(Name=rules["off"], EventBusName=bus)["State"]
    assert state == "ENABLED", f"after EnableRule the rule describes as {state!r}"

    # Enabling propagates asynchronously: re-send a bounded number of fresh events until one lands.
    sent_after = []
    off_inputs: list[dict] = []
    for n in range(1, 6):
        sent_after.append(send(n))
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not off_inputs:
            off_inputs = _inputs(sfn, off_arn)
            if not off_inputs:
                time.sleep(3)
        if off_inputs:
            break
    assert off_inputs, f"the enabled rule started no execution for {len(sent_after)} fresh event(s)"
    got_ids = {i["id"] for i in off_inputs}
    assert held_id not in got_ids, "the event sent while the rule was DISABLED was delivered later"
    assert got_ids <= set(sent_after), (
        f"{len(got_ids - set(sent_after))} execution(s) carried an event that was never sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
