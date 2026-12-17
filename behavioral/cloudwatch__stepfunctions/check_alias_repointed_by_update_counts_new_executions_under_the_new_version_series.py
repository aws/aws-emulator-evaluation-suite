"""alias-repointed-by-update-counts-new-executions-under-the-new-version-series."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-repointed-by-update-counts-new-executions-under-the-new-version-series"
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


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:metrics",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """After UpdateStateMachineAlias moves the whole weight to a newer version, executions through
    the alias run that version, and AWS/States counts each under its routed Version series.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/version-rolling-deployment.html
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
    alias_arn = sfn.create_state_machine_alias(
        name=alias_name, routingConfiguration=[{"stateMachineVersionArn": v1, "weight": 100}],
    )["stateMachineAliasArn"]
    ctx.on_cleanup(_teardown(
        lambda: sfn.delete_state_machine_alias(stateMachineAliasArn=alias_arn), "ResourceNotFound"))
    assert alias_arn == f"{sm_arn}:{alias_name}", f"alias ARN was {alias_arn!r}"

    routed = [_run_through(ctx, sfn, alias_arn, f"before{i}") for i in range(2)]
    assert routed == [v1, v1], f"a 100% v1 alias ran versions {[r[-2:] for r in routed]!r}"

    sfn.update_state_machine_alias(
        stateMachineAliasArn=alias_arn,
        routingConfiguration=[{"stateMachineVersionArn": v2, "weight": 100}],
    )
    routing = sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)["routingConfiguration"]
    assert routing == [{"stateMachineVersionArn": v2, "weight": 100}], (
        f"alias routing after the update reads {routing!r}"
    )

    # Executions started within a few seconds of the update may still use the previous routing.
    for attempt in range(10):
        routed.append(_run_through(ctx, sfn, alias_arn, f"after{attempt}"))
        if routed[-1] == v2:
            break
        time.sleep(min(2 ** attempt, 8))
    assert routed[-1] == v2, f"no execution through the updated alias ran version 2: {routed!r}"
    tail = [_run_through(ctx, sfn, alias_arn, f"settled{i}") for i in range(2)]
    assert tail == [v2, v2], f"once version 2 served, later executions ran {tail!r}"
    routed.extend(tail)

    want_v1 = routed.count(v1)
    want_v2 = routed.count(v2)
    sm_d = [{"Name": "StateMachineArn", "Value": sm_arn}]
    series = {
        "v1": (sm_d + [{"Name": "Version", "Value": "1"}], float(want_v1)),
        "v2": (sm_d + [{"Name": "Version", "Value": "2"}], float(want_v2)),
        "alias": (sm_d + [{"Name": "Alias", "Value": alias_name}], float(len(routed))),
    }
    seen: dict = {}
    deadline = time.monotonic() + _cap(ctx, 600)
    pause = 2.0
    while True:
        seen = {k: _started_sum(cw, dims, since) for k, (dims, _) in series.items()}
        if all(seen[k] == want for k, (_, want) in series.items()):
            break
        if time.monotonic() > deadline:
            break
        time.sleep(pause)  # backs off: AWS/States datapoints land about a minute apart
        pause = min(pause * 2, 15.0)
    expected = {k: want for k, (_, want) in series.items()}
    assert seen == expected, (
        f"ExecutionsStarted sums per series were {seen!r}, expected {expected!r} from DescribeExecution"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
