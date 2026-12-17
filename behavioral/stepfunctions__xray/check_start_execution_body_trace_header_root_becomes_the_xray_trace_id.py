"""start-execution-body-trace-header-root-becomes-the-xray-trace-id."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-body-trace-header-root-becomes-the-xray-trace-id"
GROUP = "tracing"
SERVICES = ["stepfunctions", "xray"]

_ROOT = re.compile(r"Root=(1-[0-9a-f]{8}-[0-9a-f]{24})")
_ORIGIN = "AWS::StepFunctions::StateMachine"
# A Standard machine with closed executions stays DELETING for minutes.
_GONE_DEADLINE_S = 600.0
_TRACE_DEADLINE_S = 300.0


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_trace_id() -> str:
    """An X-Ray trace id: version 1, the epoch second in hex, 96 random bits."""
    return f"1-{int(time.time()):08x}-{secrets.token_hex(12)}"


def _role(ctx, iam) -> str:
    """An execution role Step Functions can assume, allowed only to write X-Ray segments."""
    name = ctx.unique_name("sim2real-xsvc-sfn-trace-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[\w-]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN not of the form arn:<partition>:iam::<account>:role/<name>: {arn!r}"
    )
    writes = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "xray:PutTraceSegments", "xray:PutTelemetryRecords",
            "xray:GetSamplingRules", "xray:GetSamplingTargets"]}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="segments", PolicyDocument=json.dumps(writes))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="segments"), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it no longer describes, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _GONE_DEADLINE_S
    while time.monotonic() < deadline:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"state machine still describes {_GONE_DEADLINE_S:.0f} s after its delete: {arn}")


def _machine(ctx, sfn, role_arn: str) -> tuple[str, str]:
    """A traced Standard state machine whose one Task reads X-Ray with the role's own grant."""
    name = ctx.unique_name("sim2real-xsvc-traced-")
    definition = {"StartAt": "ReadSampling", "States": {
        "ReadSampling": {"Type": "Task", "Resource": "arn:aws:states:::aws-sdk:xray:getSamplingRules",
                         "Parameters": {}, "ResultPath": None, "End": True}}}
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tracingConfiguration={"enabled": True},
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _drop_machine(sfn, arn), "StateMachineDoesNotExist"))
    assert re.fullmatch(rf"arn:[\w-]+:states:{ctx.region}:{ctx.account}:stateMachine:{re.escape(name)}", arn), (
        f"CreateStateMachine returned an ARN not of the form "
        f"arn:<partition>:states:<region>:<account>:stateMachine:<name>: {arn!r}"
    )
    return name, arn


def _finished(sfn, execution_arn: str) -> dict:
    """DescribeExecution once the execution leaves RUNNING."""
    deadline = time.monotonic() + 45.0
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} 45 s after it started")
        time.sleep(1)


def _role_not_ready(desc: dict) -> bool:
    """The new role is not yet assumable by Step Functions, or its grant has not reached the Task."""
    error, cause = desc.get("error") or "", desc.get("cause") or ""
    return "AccessDenied" in error or "is not authorized to assume the provided role" in cause


def _traced_run(ctx, sfn, machine_name: str, machine_arn: str) -> tuple[str, dict]:
    """Start with a fresh body traceHeader; a run whose Task the new role's grant has not yet
    reached is retried with a new trace id, so the asserted trace is one whose writes were allowed."""
    for attempt in range(6):
        root = _new_trace_id()
        run_name = ctx.unique_name("traced-run-")
        execution_arn = sfn.start_execution(
            stateMachineArn=machine_arn, name=run_name,
            input=json.dumps({"order": 7}), traceHeader=f"Root={root};Sampled=1",
        )["executionArn"]
        assert re.fullmatch(
            rf"arn:[\w-]+:states:{ctx.region}:{ctx.account}:execution:"
            rf"{re.escape(machine_name)}:{re.escape(run_name)}", execution_arn), (
            f"StartExecution returned an ARN not of the form "
            f"arn:<partition>:states:<region>:<account>:execution:<machine>:<run>: {execution_arn!r}"
        )
        desc = _finished(sfn, execution_arn)
        if desc["status"] == "SUCCEEDED" or not _role_not_ready(desc):
            return root, desc
        time.sleep(min(2 ** attempt, 15))
    return root, desc


def _machine_segments(ctx, xray, trace_id: str, name: str) -> list[dict]:
    """Poll BatchGetTraces until the trace holds the state machine's own segment."""
    left = ctx.time_left()
    budget = _TRACE_DEADLINE_S if left is None else max(5.0, min(_TRACE_DEADLINE_S, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        traces = xray.batch_get_traces(TraceIds=[trace_id])["Traces"]
        docs = [json.loads(s["Document"]) for t in traces for s in t.get("Segments", [])]
        own = [d for d in docs if d.get("name") == name and d.get("origin") == _ORIGIN]
        if own:
            return own
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no {_ORIGIN} segment named after the state machine reached trace {trace_id} "
                f"within {budget:.0f} s; segments seen: {[(d.get('name'), d.get('origin')) for d in docs]!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Root=<id>;Sampled=1 traceHeader in the StartExecution body becomes the execution's X-Ray
    trace: DescribeExecution echoes the Root and X-Ray holds the state machine's segment under it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-xray-tracing.html
    """
    sfn = ctx.client("stepfunctions")
    xray = ctx.client("xray")
    role_arn = _role(ctx, ctx.client("iam"))
    name, machine_arn = _machine(ctx, sfn, role_arn)

    root, desc = _traced_run(ctx, sfn, name, machine_arn)
    assert desc["status"] == "SUCCEEDED", (
        f"the traced execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    assert json.loads(desc["output"]) == {"order": 7}, f"execution output was {desc.get('output')!r}"

    echoed = _ROOT.search(desc.get("traceHeader") or "")
    assert echoed is not None, f"DescribeExecution carried no Root trace id: {desc.get('traceHeader')!r}"
    assert echoed.group(1) == root, (
        f"DescribeExecution reports Root {echoed.group(1)!r}; the request body supplied {root!r}"
    )

    segments = _machine_segments(ctx, xray, root, name)
    trace_ids = {s.get("trace_id") for s in segments}
    assert trace_ids == {root}, f"the state machine's segments carry trace ids {sorted(trace_ids)!r}, not {root!r}"
    assert all(s.get("end_time", 0) >= s.get("start_time", 0) > 0 for s in segments), (
        f"a state machine segment is not closed: {segments!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
