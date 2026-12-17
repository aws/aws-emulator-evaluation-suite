"""alias-update-with-weights-short-of-100-rejected-and-executions-keep-counting-under-the-old-version."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-update-with-weights-short-of-100-rejected-and-executions-keep-counting-under-the-old-version"
GROUP = "alias-routing"
SERVICES = ["cloudwatch", "stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _definition(release: str) -> str:
    return json.dumps({
        "StartAt": "Stamp",
        "States": {"Stamp": {"Type": "Pass", "Result": {"release": release}, "End": True}},
    })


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


def _cap(ctx, wanted: float, margin: float = 60.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-xsvc-sfnrole-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_state_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it reads DELETING or is gone, before its role goes."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine neither DELETING nor gone 30 s after DeleteStateMachine")


def _create_state_machine(ctx, sfn, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-sm-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=_definition("first"), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by states.amazonaws.com until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _drop_state_machine(sfn, a))
    assert re.fullmatch(
        rf"arn:aws[-a-z]*:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(name)}",
        arn,
    ), f"state machine ARN has an unexpected form: {arn!r}"
    return arn


def _run_through(ctx, sfn, alias_arn: str, label: str) -> str:
    """Start one execution through the alias, wait for SUCCEEDED, return the version it ran."""
    exe = sfn.start_execution(
        stateMachineArn=alias_arn, name=ctx.unique_name(f"sim2real-{label}-"), input="{}"
    )["executionArn"]
    deadline = time.monotonic() + _cap(ctx, 120)
    while True:
        desc = sfn.describe_execution(executionArn=exe)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"execution {label} still RUNNING after its wait")
        time.sleep(1)
    assert desc["status"] == "SUCCEEDED", f"execution {label} ended {desc['status']!r}"
    assert desc.get("stateMachineAliasArn") == alias_arn, (
        f"execution {label} reports alias {desc.get('stateMachineAliasArn')!r}, not the one it was started on"
    )
    return desc["stateMachineVersionArn"]


def _started_sum(cw, dims, since) -> float:
    points = cw.get_metric_statistics(
        Namespace="AWS/States", MetricName="ExecutionsStarted", Dimensions=dims,
        StartTime=since, EndTime=datetime.now(timezone.utc) + timedelta(minutes=2),
        Period=60, Statistics=["Sum"],
    )["Datapoints"]
    return sum(p["Sum"] for p in points)


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:metrics",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """UpdateStateMachineAlias refuses a two-version routing whose weights sum to 90, the alias keeps
    its old routing, and AWS/States counts the executions that follow only under the old version.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_UpdateStateMachineAlias.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/procedure-cw-metrics.html
    """
    sfn = ctx.client("stepfunctions")
    cw = ctx.client("cloudwatch")
    iam = ctx.client("iam")
    since = datetime.now(timezone.utc) - timedelta(minutes=2)

    role_arn = _make_role(ctx, iam)
    sm_arn = _create_state_machine(ctx, sfn, role_arn)
    v1 = sfn.publish_state_machine_version(stateMachineArn=sm_arn)["stateMachineVersionArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine_version(stateMachineVersionArn=v1),
                             "ResourceNotFound"))
    sfn.update_state_machine(stateMachineArn=sm_arn, definition=_definition("second"))
    v2 = sfn.publish_state_machine_version(stateMachineArn=sm_arn)["stateMachineVersionArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine_version(stateMachineVersionArn=v2),
                             "ResourceNotFound"))
    assert v1 == f"{sm_arn}:1" and v2 == f"{sm_arn}:2", f"versions published as {v1!r}, {v2!r}"

    alias_name = "live"
    original = [{"stateMachineVersionArn": v1, "weight": 100}]
    alias_arn = sfn.create_state_machine_alias(
        name=alias_name, routingConfiguration=original,
    )["stateMachineAliasArn"]
    ctx.on_cleanup(_teardown(
        lambda: sfn.delete_state_machine_alias(stateMachineAliasArn=alias_arn), "ResourceNotFound"))
    assert alias_arn == f"{sm_arn}:{alias_name}", f"alias ARN was {alias_arn!r}"

    short = [{"stateMachineVersionArn": v1, "weight": 50}, {"stateMachineVersionArn": v2, "weight": 40}]
    got = _refusal(lambda: sfn.update_state_machine_alias(
        stateMachineAliasArn=alias_arn, routingConfiguration=short))
    weights = ", ".join(str(r["weight"]) for r in short)
    want = ("ValidationException",
            f"Sum of routing configuration weights must equal 100. Received: [{weights}]")
    assert got == want, f"weights summing to 90 were refused with {got!r}, expected {want!r}"

    routing = sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)["routingConfiguration"]
    assert routing == original, f"a refused update changed the alias routing to {routing!r}"

    routed = [_run_through(ctx, sfn, alias_arn, f"after{i}") for i in range(3)]
    assert routed == [v1, v1, v1], f"after the refusal the alias ran {routed!r}"

    sm_d = [{"Name": "StateMachineArn", "Value": sm_arn}]
    v1_d = sm_d + [{"Name": "Version", "Value": "1"}]
    v2_d = sm_d + [{"Name": "Version", "Value": "2"}]
    seen_v1 = 0.0
    deadline = time.monotonic() + _cap(ctx, 600)
    pause = 2.0
    while True:
        seen_v1 = _started_sum(cw, v1_d, since)
        if seen_v1 == 3.0 or time.monotonic() > deadline:
            break
        time.sleep(pause)  # backs off: AWS/States datapoints land about a minute apart
        pause = min(pause * 2, 15.0)
    assert seen_v1 == 3.0, f"ExecutionsStarted under Version 1 summed {seen_v1!r}, expected 3"

    split = [{"stateMachineVersionArn": v1, "weight": 60}, {"stateMachineVersionArn": v2, "weight": 40}]
    sfn.update_state_machine_alias(stateMachineAliasArn=alias_arn, routingConfiguration=split)
    routing = sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)["routingConfiguration"]
    assert sorted(routing, key=lambda r: r["weight"]) == sorted(split, key=lambda r: r["weight"]), (
        f"weights summing to 100 left the alias routing at {routing!r}"
    )

    # Control on the Version 2 series itself: exactly one execution is ever routed to version 2,
    # through a second alias created on it alone, so once its datapoint lands the series sums to 1
    # only if the refused phase added nothing to it.
    control_arn = sfn.create_state_machine_alias(
        name="control", routingConfiguration=[{"stateMachineVersionArn": v2, "weight": 100}],
    )["stateMachineAliasArn"]
    ctx.on_cleanup(_teardown(
        lambda: sfn.delete_state_machine_alias(stateMachineAliasArn=control_arn), "ResourceNotFound"))
    control = _run_through(ctx, sfn, control_arn, "control")
    assert control == v2, f"an alias routing all weight to version 2 ran {control!r}"
    seen_v2 = 0.0
    deadline = time.monotonic() + _cap(ctx, 600)
    pause = 2.0
    while True:
        seen_v2 = _started_sum(cw, v2_d, since)
        if seen_v2 >= 1.0 or time.monotonic() > deadline:
            break
        time.sleep(pause)  # backs off: AWS/States datapoints land about a minute apart
        pause = min(pause * 2, 15.0)
    assert seen_v2 == 1.0, (
        f"ExecutionsStarted under Version 2 summed {seen_v2!r}; only the one control execution ran it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
