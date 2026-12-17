"""batch-size-one-starts-one-execution-per-event."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-size-one-starts-one-execution-per-event"
GROUP = "subscriber-state-machine-target"
SERVICES = ["eventbridgev2", "stepfunctions"]

_WAIT_S = 120.0
_TEARDOWN_S = 40.0
_SM_GONE_S = 240.0
_DELIVERY_S = 240.0
_REPUBLISH_S = 10.0
_DETAIL_TYPE = "sim2real-sfn-batch-probe"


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


def _remove_bus(ebv2, bus_arn: str, budget_s: float = _TEARDOWN_S) -> None:
    """Delete the bus, waiting while it is still settling into a deletable state."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ebv2.delete_event_bus(EventBusArn=bus_arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code not in ("InvalidStateException", "ResourceInUseException"):
                raise
            if time.monotonic() > deadline:
                raise
            time.sleep(2)


def _remove_subscriber(ebv2, sub_arn: str, budget_s: float = _TEARDOWN_S) -> None:
    """Delete the subscriber and wait until it no longer describes, so its role outlives it."""
    try:
        ebv2.delete_subscriber(SubscriberArn=sub_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ebv2.describe_subscriber(SubscriberArn=sub_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"subscriber still describes {budget_s}s after its delete")
        time.sleep(2)


def _remove_state_machine(sfn, sm_arn: str, budget_s: float = _TEARDOWN_S) -> None:
    """Delete the state machine and wait until it is gone, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=sm_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=sm_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still describes {budget_s}s after its delete")
        time.sleep(2)


def _role(ctx, iam, principal: str, policy: dict | None) -> str:
    name = ctx.unique_name("sim2real-xsvc-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver"), "NoSuchEntity"))
    return arn


def _state_machine(ctx, sfn, role_arn: str) -> str:
    """A Standard Pass machine, retrying only while its fresh role is not yet assumable."""
    definition = json.dumps({"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}})
    name = ctx.unique_name("sim2real-xsvc-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _remove_state_machine(sfn, arn))
    return arn


def _executions(sfn, sm_arn: str, seen: dict) -> None:
    """Fold every not-yet-read execution of the machine into ``seen`` (arn -> description)."""
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=sm_arn):
        for summary in page["executions"]:
            arn = summary["executionArn"]
            if arn not in seen or seen[arn]["status"] == "RUNNING":
                seen[arn] = sfn.describe_execution(executionArn=arn)


def _markers(description: dict) -> list:
    """The ``marker`` of every event in an execution's input, in input order."""
    events = json.loads(description["input"])
    if not isinstance(events, list):
        return [("not-a-list", type(events).__name__)]
    return [e.get("detail", {}).get("marker") if isinstance(e, dict) else None for e in events]


def _publish(ebv2, bus_arn: str, source: str, markers: list) -> None:
    put = ebv2.put_events(EventBusArn=bus_arn, Entries=[
        {"Source": source, "DetailType": _DETAIL_TYPE, "Detail": json.dumps({"marker": m})}
        for m in markers])
    assert put["FailedEntryCount"] == 0, f"PutEvents refused an entry: {put['Entries']!r}"


@tags("axis:happy-path", "cap:c5", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A subscriber with MaxBatchSize 1 starts one state machine execution per published event,
    each execution's input a one-element JSON array holding that event, which a Pass state echoes.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-custom-bus-target-sfn.html
    """
    ebv2 = ctx.client("eventbridgev2")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    source = ctx.unique_name("sim2real.batch.")

    bus_arn = ebv2.create_event_bus(Name=ctx.unique_name("sim2real-xsvc-bus-"),
                                    Tags={"sim2real": CHECK})["EventBusArn"]
    ctx.on_cleanup(lambda: _remove_bus(ebv2, bus_arn))
    deadline = time.monotonic() + _WAIT_S
    while (state := ebv2.describe_event_bus(EventBusArn=bus_arn)["State"]) != "ACTIVE":
        assert time.monotonic() < deadline, f"bus stayed {state!r}, never ACTIVE"
        time.sleep(2)

    sm_arn = _state_machine(ctx, sfn, _role(ctx, iam, "states.amazonaws.com", None))
    delivery_role = _role(ctx, iam, "events.amazonaws.com", {
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "states:StartExecution", "Resource": sm_arn}]})

    sub_arn = ebv2.create_subscriber(
        Name=ctx.unique_name("sim2real-xsvc-sub-"), EventBusArn=bus_arn,
        InvokeConfiguration={"RoleArn": delivery_role, "TargetArn": sm_arn,
                             "StepFunctionsParameters": {"InvocationType": "EVENT"}},
        BatchConfiguration={"MaxBatchSize": 1, "MaxBatchWindowInSeconds": 0},
        Tags={"sim2real": CHECK},
    )["SubscriberArn"]
    ctx.on_cleanup(lambda: _remove_subscriber(ebv2, sub_arn))

    # The subscriber and its role take effect asynchronously: republish a warm-up event until
    # one execution carries it, then publish the graded events once.
    seen: dict = {}
    warm = ctx.unique_name("warm-")
    deadline = time.monotonic() + _DELIVERY_S
    next_put = 0.0
    while not any(warm in _markers(d) for d in seen.values()):
        assert time.monotonic() < deadline, (
            f"no execution carried the warm-up event within {_DELIVERY_S}s; "
            f"{len(seen)} execution(s), first inputs {[d['input'][:300] for d in seen.values()][:2]!r}")
        if time.monotonic() >= next_put:
            _publish(ebv2, bus_arn, source, [warm])
            next_put = time.monotonic() + _REPUBLISH_S
        time.sleep(2)
        _executions(sfn, sm_arn, seen)

    sent = [ctx.unique_name(f"evt{i}-") for i in range(3)]
    _publish(ebv2, bus_arn, source, sent)
    deadline = time.monotonic() + _DELIVERY_S
    while True:
        _executions(sfn, sm_arn, seen)
        graded = {a: d for a, d in seen.items() if set(_markers(d)) & set(sent)}
        covered = {m for d in graded.values() for m in _markers(d)}
        if set(sent) <= covered and all(d["status"] != "RUNNING" for d in graded.values()):
            break
        assert time.monotonic() < deadline, (
            f"after {_DELIVERY_S}s executions covered {sorted(covered & set(sent))!r} "
            f"of {len(sent)} events")
        time.sleep(2)

    for desc in graded.values():
        events = json.loads(desc["input"])
        assert isinstance(events, list) and len(events) == 1, (
            f"an execution input held {len(events) if isinstance(events, list) else events!r} "
            f"events, expected a one-element array")
        event = events[0]
        assert event.get("source") == source, f"event source {event.get('source')!r} != {source!r}"
        assert event.get("detail-type") == _DETAIL_TYPE, (
            f"event detail-type {event.get('detail-type')!r} != {_DETAIL_TYPE!r}")
        assert desc["status"] == "SUCCEEDED", f"execution ended {desc['status']!r}, not SUCCEEDED"
        assert json.loads(desc["output"]) == events, (
            f"Pass output {desc['output'][:300]!r} differs from its input {desc['input'][:300]!r}")
    assert len(graded) >= len(sent), (
        f"{len(sent)} events with MaxBatchSize 1 started only {len(graded)} execution(s)")
    carried = {m for d in graded.values() for m in _markers(d)}
    assert carried == set(sent), (
        f"graded executions carried {len(carried)} distinct markers, expected exactly the "
        f"{len(sent)} published: extra {sorted(carried - set(sent))!r}")

    # The subscriber goes first so nothing starts an execution, then the machine; both deletes
    # finish asynchronously (a deleted machine can describe for minutes), so each is awaited
    # here, before its role's teardown, rather than in the bounded teardown.
    _remove_subscriber(ebv2, sub_arn, _WAIT_S)
    _remove_state_machine(sfn, sm_arn, _SM_GONE_S)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
