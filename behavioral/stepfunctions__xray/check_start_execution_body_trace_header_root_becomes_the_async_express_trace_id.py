"""start-execution-body-trace-header-root-becomes-the-async-express-trace-id."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-body-trace-header-root-becomes-the-async-express-trace-id"
GROUP = "tracing"
SERVICES = ["stepfunctions", "xray"]

_MACHINE_ORIGIN = "AWS::StepFunctions::StateMachine"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_SEGMENT_WRITES = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
        "xray:PutTraceSegments", "xray:PutTelemetryRecords",
        "xray:GetSamplingRules", "xray:GetSamplingTargets"]}],
}
# A Task that runs under the execution role, so a success shows the role was assumed.
_DEFINITION = {
    "StartAt": "Caller",
    "States": {"Caller": {"Type": "Task", "Resource": "arn:aws:states:::aws-sdk:sts:getCallerIdentity",
                          "Parameters": {}, "ResultSelector": {"account.$": "$.Account"},
                          "ResultPath": "$.caller", "End": True}},
}
_NOT_YET_ASSUMABLE = "is not authorized to assume the provided role"


def _teardown(undo, *not_found: str):
    """A cleanup that calls ``undo`` and treats only the given not-found codes as done."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _new_trace_id() -> str:
    """An X-Ray trace id: version 1, the current epoch second in hex, 96 random bits."""
    return f"1-{int(time.time()):08x}-{secrets.token_hex(12)}"


def _make_role(ctx, iam, name: str) -> str:
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="trace-writes",
                        PolicyDocument=json.dumps(_SEGMENT_WRITES))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="trace-writes"), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str) -> None:
    """Delete the machine and wait until it no longer answers, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + 45.0
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still {status!r} after its delete")
        time.sleep(2)


def _make_machine(ctx, sfn, name: str, role_arn: str) -> str:
    """An EXPRESS machine with tracing on, retried while its new role is not yet assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, type="EXPRESS",
                definition=json.dumps(_DEFINITION), tracingConfiguration={"enabled": True},
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a))
        return arn
    raise AssertionError("unreachable")


def _warm_up(sfn, machine_arn: str) -> dict:
    """A synchronous run, repeated only while the new role cannot yet be assumed."""
    delay = 2.0
    for attempt in range(8):
        reply = sfn.start_sync_execution(stateMachineArn=machine_arn, input=json.dumps({"sku": "warm"}))
        if _NOT_YET_ASSUMABLE not in (reply.get("cause") or "") or attempt == 7:
            return reply
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _machine_segments(ctx, xray, trace_id: str, name: str) -> list[dict]:
    """The trace's segment documents, polled until one from the named machine is present."""
    left = ctx.time_left()
    budget = 420.0 if left is None else max(5.0, min(420.0, left - 60.0))
    deadline = time.monotonic() + budget
    docs: list[dict] = []
    while True:
        traces = xray.batch_get_traces(TraceIds=[trace_id])["Traces"]
        docs = [json.loads(s["Document"]) for t in traces for s in t.get("Segments", [])]
        if any(d.get("origin") == _MACHINE_ORIGIN and d.get("name") == name for d in docs):
            return docs
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no {_MACHINE_ORIGIN} segment named {name!r} in trace {trace_id!r} within "
                f"{budget:.0f} s; segments seen: {[(d.get('name'), d.get('origin')) for d in docs]!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An asynchronous Express run started with a body traceHeader Root=<id>;Sampled=1 records its
    state machine segment in X-Ray under exactly that trace id, the only place the id is visible.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-xray-tracing.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    xray = ctx.client("xray")
    role_name = ctx.unique_name("sim2real-xsvc-async-trace-")
    machine_name = ctx.unique_name("sim2real-xsvc-async-trace-")

    role_arn = _make_role(ctx, iam, role_name)
    machine_arn = _make_machine(ctx, sfn, machine_name, role_arn)
    assert machine_arn.endswith(f":stateMachine:{machine_name}"), (
        f"CreateStateMachine returned an ARN not ending in the machine name: {machine_arn!r}"
    )
    warm = _warm_up(sfn, machine_arn)
    assert warm["status"] == "SUCCEEDED", (
        f"a synchronous run ended {warm['status']!r}: {warm.get('error')!r} {warm.get('cause')!r}"
    )
    assert json.loads(warm["output"]) == {"sku": "warm", "caller": {"account": ctx.account}}, (
        f"the synchronous run's output was {warm.get('output')!r}"
    )

    root = _new_trace_id()
    started = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps({"sku": ctx.unique_name("sku-")}),
        traceHeader=f"Root={root};Sampled=1",
    )
    prefix = machine_arn.replace(":stateMachine:", ":express:", 1) + ":"
    assert started["executionArn"].startswith(prefix), (
        f"an Express StartExecution returned {started['executionArn']!r}, not an ARN under {prefix!r}"
    )

    docs = _machine_segments(ctx, xray, root, machine_name)
    own = [d for d in docs if d.get("origin") == _MACHINE_ORIGIN and d.get("name") == machine_name]
    assert {d.get("trace_id") for d in own} == {root}, (
        f"the machine's segments carry trace ids {sorted({str(d.get('trace_id')) for d in own})!r}"
    )
    assert all(d.get("end_time", 0) >= d.get("start_time", 0) > 0 for d in own), (
        f"a machine segment has no closed time span: "
        f"{[(d.get('start_time'), d.get('end_time')) for d in own]!r}"
    )
    assert all(d.get("fault") is not True and d.get("error") is not True for d in own), (
        f"a segment of the run is marked failed: {own!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
