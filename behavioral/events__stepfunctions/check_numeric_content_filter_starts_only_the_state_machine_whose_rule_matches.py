"""numeric-content-filter-starts-only-the-state-machine-whose-rule-matches."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'numeric-content-filter-starts-only-the-state-machine-whose-rule-matches'
GROUP = 'event-routing'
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


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A numeric range in a rule's pattern routes each event to the one state machine whose rule
    matches, with the event as execution input; a string-typed amount satisfies neither range.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    events = ctx.client("events")

    high_name = ctx.unique_name("sim2real-xsvc-hi-")
    low_name = ctx.unique_name("sim2real-xsvc-lo-")
    machine_arns = [
        f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{n}" for n in (high_name, low_name)
    ]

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

    high_arn = _create_machine(sfn, high_name, sm_role_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, high_arn), "StateMachineDoesNotExist"))
    low_arn = _create_machine(sfn, low_name, sm_role_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, low_arn), "StateMachineDoesNotExist"))
    assert [high_arn, low_arn] == machine_arns, (
        f"state machine ARNs did not take the documented form; got {[high_arn, low_arn]!r}"
    )

    # fixed-wait: no API reports when EventBridge can assume a new role; an event sent before
    # then fails its delivery, so the roles get time to propagate before anything is sent.
    time.sleep(30)

    bus = ctx.unique_name("sim2real-xsvc-bus-")
    events.create_event_bus(Name=bus, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    source = "sim2real.orders"
    for rule_name, op, arn in (
        (ctx.unique_name("sim2real-xsvc-rhi-"), [">", 100], high_arn),
        (ctx.unique_name("sim2real-xsvc-rlo-"), ["<=", 100], low_arn),
    ):
        pattern = {"source": [source], "detail": {"amount": [{"numeric": op}]}}
        events.put_rule(Name=rule_name, EventBusName=bus, EventPattern=json.dumps(pattern),
                        State="ENABLED", Tags=_TAG)
        ctx.on_cleanup(_teardown(
            lambda r=rule_name: events.delete_rule(Name=r, EventBusName=bus),
            "ResourceNotFoundException"))
        put = events.put_targets(Rule=rule_name, EventBusName=bus,
                                 Targets=[{"Id": "machine", "Arn": arn, "RoleArn": events_role_arn}])
        ctx.on_cleanup(_teardown(
            lambda r=rule_name: events.remove_targets(Rule=r, EventBusName=bus, Ids=["machine"]),
            "ResourceNotFoundException"))
        assert put["FailedEntryCount"] == 0, f"PutTargets refused the target: {put['FailedEntries']!r}"

    first = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": "OrderPlaced",
         "Detail": json.dumps({"amount": 250})},
        {"EventBusName": bus, "Source": source, "DetailType": "OrderPlaced",
         "Detail": json.dumps({"amount": "250"})},
    ])
    assert first["FailedEntryCount"] == 0, f"PutEvents refused an entry: {first['Entries']!r}"
    numeric_id, string_id = (e["EventId"] for e in first["Entries"])

    latency, _ = _wait_for(sfn, high_arn, 1)
    counts = _hold(sfn, [high_arn, low_arn], max(10.0, 3 * latency))
    assert counts == {high_arn: 1, low_arn: 0}, (
        f"after the 250 and '250' events, executions were high={counts[high_arn]} "
        f"low={counts[low_arn]}; expected high=1 (numeric only) and low=0"
    )
    high_inputs = _inputs(sfn, high_arn)
    started = high_inputs[0]
    assert started["id"] == numeric_id and started["id"] != string_id, (
        "the high-range execution input is not the event whose amount is the number 250"
    )
    assert started["detail"] == {"amount": 250} and started["source"] == source, (
        f"execution input carried detail={started.get('detail')!r} source={started.get('source')!r}"
    )
    assert started["detail-type"] == "OrderPlaced" and started["account"] == ctx.account, (
        f"execution input envelope was detail-type={started.get('detail-type')!r}"
    )

    second = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": "OrderPlaced",
         "Detail": json.dumps({"amount": 100})},
    ])
    assert second["FailedEntryCount"] == 0, f"PutEvents refused an entry: {second['Entries']!r}"
    boundary_id = second["Entries"][0]["EventId"]

    _, low_inputs = _wait_for(sfn, low_arn, 1)
    assert [i["id"] for i in low_inputs] == [boundary_id], (
        f"the low-range machine started {len(low_inputs)} execution(s), expected exactly the "
        "amount-100 event"
    )
    assert low_inputs[0]["detail"] == {"amount": 100}, (
        f"low-range execution input detail was {low_inputs[0].get('detail')!r}"
    )
    after = _hold(sfn, [high_arn], max(10.0, 3 * latency))
    assert after[high_arn] == 1, (
        f"the high-range machine has {after[high_arn]} executions; amount 100 is not > 100"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
