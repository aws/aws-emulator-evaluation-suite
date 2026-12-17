"""sfn-target-batch-size-above-target-maximum-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sfn-target-batch-size-above-target-maximum-rejected"
GROUP = "subscriber-batching"
SERVICES = ["eventbridgev2", "stepfunctions"]

_TAGS = {"sim2real": CHECK}
_BUS_ACTIVE_S = 90.0
_CREATE_ATTEMPTS = 8
_OVER_MESSAGE = "BatchConfiguration.MaxBatchSize must be between 1 and 100 for this target"


def _quiet(undo, *not_found: str) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _role(ctx, iam, principal: str, policy: dict | None) -> str:
    name = ctx.unique_name("sim2real-xsvc-ebxr-")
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
                name=ctx.unique_name("sim2real-xsvc-ebxm-"), roleArn=role_arn, type="STANDARD",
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
    arn = ebv2.create_event_bus(Name=ctx.unique_name("sim2real-xsvc-ebxb-"), Tags=_TAGS,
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


def _create(ebv2, **request) -> dict:
    """CreateSubscriber, retried only while the bus still applies the previous subscriber create."""
    delay = 1.0
    for _ in range(_CREATE_ATTEMPTS - 1):
        try:
            return ebv2.create_subscriber(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConcurrentModificationException":
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    return ebv2.create_subscriber(**request)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of a refused call; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the create returned {result!r}")


def _names_on(ebv2, bus_arn: str) -> set[str]:
    names, token = set(), None
    while True:
        page = ebv2.list_subscribers(EventBusArn=bus_arn, **({"NextToken": token} if token else {}))
        names |= {s["Name"] for s in page["Subscribers"]}
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """A Step Functions target caps MaxBatchSize at 100: 101 is refused and creates nothing, while
    100 is stored as sent, an omitted BatchConfiguration reads back the target default of 10, and an
    update to 50 is stored while a later update to 101 is refused and leaves 50 in place.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-eventsv2-subscriber-batchconfiguration.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    ebv2 = ctx.client("eventbridgev2")

    sm_arn = _machine(ctx, sfn, _role(ctx, iam, "states.amazonaws.com", None))
    delivery_role = _role(ctx, iam, "events.amazonaws.com", {
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "states:StartExecution", "Resource": sm_arn}]})
    bus_arn = _bus(ctx, ebv2)
    invoke = {"TargetArn": sm_arn, "RoleArn": delivery_role,
              "StepFunctionsParameters": {"InvocationType": "EVENT"}}

    made, made_arns, made_names = {}, {}, []
    for label, batching in (("limit", {"MaxBatchSize": 100}), ("default", None)):
        name = ctx.unique_name(f"sim2real-xsvc-ebx{label}-")
        extra = {"BatchConfiguration": batching} if batching else {}
        arn = _create(ebv2, Name=name, EventBusArn=bus_arn, Tags=_TAGS,
                      ClientToken=uuid.uuid4().hex, InvokeConfiguration=invoke, **extra,
                      )["SubscriberArn"]
        ctx.on_cleanup(lambda a=arn: _drop_subscriber(ebv2, a))
        made_arns[label] = arn
        made_names.append(name)
        made[label] = ebv2.describe_subscriber(SubscriberArn=arn)["BatchConfiguration"]
    assert made["limit"].get("MaxBatchSize") == 100, f"MaxBatchSize 100 stored as {made['limit']!r}"
    assert made["default"].get("MaxBatchSize") == 10, (
        f"omitted BatchConfiguration read back {made['default']!r}, expected MaxBatchSize 10")

    refused_name = ctx.unique_name("sim2real-xsvc-ebxover-")

    def over():
        result = _create(ebv2, Name=refused_name, EventBusArn=bus_arn, Tags=_TAGS,
                         ClientToken=uuid.uuid4().hex, InvokeConfiguration=invoke,
                         BatchConfiguration={"MaxBatchSize": 101})
        ctx.on_cleanup(lambda a=result["SubscriberArn"]: _drop_subscriber(ebv2, a))
        return result

    got = _refusal(over)
    assert got == ("InvalidInputException", _OVER_MESSAGE), f"MaxBatchSize 101 answered {got!r}"
    names = _names_on(ebv2, bus_arn)
    assert refused_name not in names, "the refused subscriber is listed on the bus"
    assert names == set(made_names), f"the check's bus lists {sorted(names)!r}, expected its two"

    ebv2.update_subscriber(SubscriberArn=made_arns["limit"], BatchConfiguration={"MaxBatchSize": 50})
    lowered = ebv2.describe_subscriber(SubscriberArn=made_arns["limit"])["BatchConfiguration"]
    assert lowered.get("MaxBatchSize") == 50, f"UpdateSubscriber to 50 stored {lowered!r}"

    got = _refusal(lambda: ebv2.update_subscriber(SubscriberArn=made_arns["limit"],
                                                  BatchConfiguration={"MaxBatchSize": 101}))
    assert got == ("InvalidInputException", _OVER_MESSAGE), (
        f"UpdateSubscriber to MaxBatchSize 101 answered {got!r}")
    kept = ebv2.describe_subscriber(SubscriberArn=made_arns["limit"])["BatchConfiguration"]
    assert kept.get("MaxBatchSize") == 50, f"refused update left BatchConfiguration {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
