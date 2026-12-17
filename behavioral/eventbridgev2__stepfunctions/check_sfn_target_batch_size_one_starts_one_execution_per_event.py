"""sfn-target-batch-size-one-starts-one-execution-per-event."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sfn-target-batch-size-one-starts-one-execution-per-event"
GROUP = "subscriber-batching"
SERVICES = ["eventbridgev2", "stepfunctions"]

_TAGS = {"sim2real": CHECK}
_BUS_ACTIVE_S = 90.0
_DELIVERY_S = 180.0
_REPUBLISH_S = 10.0


def _quiet(undo, *not_found: str) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _role(ctx, iam, principal: str, policy: dict | None) -> str:
    name = ctx.unique_name("sim2real-xsvc-ebbr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _quiet(lambda: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(lambda n=name: _quiet(
            lambda: iam.delete_role_policy(RoleName=n, PolicyName="deliver"), "NoSuchEntity"))
    return arn


def _machine(ctx, sfn, role_arn: str) -> str:
    definition = {"StartAt": "Keep", "States": {"Keep": {"Type": "Pass", "End": True}}}
    delay = 1.0
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-xsvc-ebbm-"), roleArn=role_arn, type="STANDARD",
                definition=json.dumps(definition),
                tags=[{"key": k, "value": v} for k, v in _TAGS.items()])["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by states.amazonaws.com.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(lambda a=arn: _quiet(lambda: sfn.delete_state_machine(stateMachineArn=a),
                                        "StateMachineDoesNotExist"))
    return arn


def _bus(ctx, ebv2) -> str:
    arn = ebv2.create_event_bus(Name=ctx.unique_name("sim2real-xsvc-ebbb-"), Tags=_TAGS,
                                ClientToken=uuid.uuid4().hex)["EventBusArn"]
    ctx.on_cleanup(lambda a=arn: _drop_bus(ebv2, a))
    deadline = time.monotonic() + _BUS_ACTIVE_S
    while True:
        state = ebv2.describe_event_bus(EventBusArn=arn)["State"]
        if state == "ACTIVE":
            return arn
        if time.monotonic() > deadline:
            raise AssertionError(f"event bus stayed {state!r} for {_BUS_ACTIVE_S:.0f}s")
        time.sleep(2)


def _drop_bus(ebv2, arn: str) -> None:
    """Delete the bus, waiting out its own CREATING or a subscriber still being removed."""
    deadline = time.monotonic() + 60
    while True:
        try:
            ebv2.delete_event_bus(EventBusArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code not in ("InvalidStateException", "ResourceInUseException") or (
                    time.monotonic() > deadline):
                raise
            time.sleep(2)


def _drop_subscriber(ebv2, arn: str) -> None:
    """Delete the subscriber and wait until it is gone, so its role and target outlive it."""
    _quiet(lambda: ebv2.delete_subscriber(SubscriberArn=arn), "ResourceNotFoundException")
    deadline = time.monotonic() + 45
    while True:
        try:
            ebv2.describe_subscriber(SubscriberArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("subscriber still described 45s after its delete")
        time.sleep(2)


def _batches(sfn, sm_arn: str, seen: dict[str, list]) -> dict[str, list]:
    """Each execution's input (the delivered batch), keyed by execution ARN, read once each."""
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=sm_arn)
    for page in pages:
        for e in page["executions"]:
            if e["executionArn"] not in seen:
                desc = sfn.describe_execution(executionArn=e["executionArn"])
                seen[e["executionArn"]] = json.loads(desc["input"])
    return seen


def _markers(batch) -> list[str]:
    return [event["detail"]["marker"] for event in batch]


def _publish(ebv2, bus_arn: str, markers: list[str]) -> None:
    put = ebv2.put_events(EventBusArn=bus_arn, Entries=[{
        "Source": "sim2real.xsvc.batching", "DetailType": "unit",
        "Detail": json.dumps({"marker": m})} for m in markers])
    assert put["FailedEntryCount"] == 0, f"PutEvents refused entries: {put['Entries']!r}"


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With MaxBatchSize 1 a Step Functions subscriber starts one execution per event: three entries
    of one PutEvents call arrive as executions whose input batch holds exactly one event each.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-custom-bus-target-sfn.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    ebv2 = ctx.client("eventbridgev2")

    sm_arn = _machine(ctx, sfn, _role(ctx, iam, "states.amazonaws.com", None))
    delivery_role = _role(ctx, iam, "events.amazonaws.com", {
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "states:StartExecution", "Resource": sm_arn}]})
    bus_arn = _bus(ctx, ebv2)
    sub = ebv2.create_subscriber(
        Name=ctx.unique_name("sim2real-xsvc-ebbs-"), EventBusArn=bus_arn, Tags=_TAGS,
        ClientToken=uuid.uuid4().hex, BatchConfiguration={"MaxBatchSize": 1},
        InvokeConfiguration={"TargetArn": sm_arn, "RoleArn": delivery_role,
                             "StepFunctionsParameters": {"InvocationType": "EVENT"}},
    )
    ctx.on_cleanup(lambda a=sub["SubscriberArn"]: _drop_subscriber(ebv2, a))
    stored = ebv2.describe_subscriber(SubscriberArn=sub["SubscriberArn"])["BatchConfiguration"]
    assert stored.get("MaxBatchSize") == 1, f"stored BatchConfiguration {stored!r}"

    # A new subscriber starts at LATEST: republish a warm-up event until one is delivered.
    seen: dict[str, list] = {}
    warm: list[str] = []
    deadline = time.monotonic() + _DELIVERY_S
    next_put = 0.0
    while True:
        if any(set(_markers(b)) & set(warm) for b in _batches(sfn, sm_arn, seen).values()):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"no warm-up event started an execution in {_DELIVERY_S:.0f}s")
        if time.monotonic() >= next_put:
            warm.append(ctx.unique_name("warm-"))
            _publish(ebv2, bus_arn, [warm[-1]])
            next_put = time.monotonic() + _REPUBLISH_S
        time.sleep(2)

    counted = [ctx.unique_name(f"unit{i}-") for i in range(3)]
    _publish(ebv2, bus_arn, counted)
    deadline = time.monotonic() + _DELIVERY_S
    while True:
        batches = _batches(sfn, sm_arn, seen)
        holding = [b for b in batches.values() if set(_markers(b)) & set(counted)]
        arrived = {m for b in holding for m in _markers(b)} & set(counted)
        if arrived == set(counted):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"only {len(arrived)} of 3 entries started an execution in {_DELIVERY_S:.0f}s")
        time.sleep(2)

    sizes = sorted(len(b) for b in batches.values())
    assert sizes and set(sizes) == {1}, f"execution input batch sizes {sizes!r}, expected all 1"
    assert len(holding) >= 3, f"three entries arrived in {len(holding)} execution(s)"
    assert all(b[0]["source"] == "sim2real.xsvc.batching" and b[0]["account"] == ctx.account
               for b in holding), f"delivered envelopes {holding!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
