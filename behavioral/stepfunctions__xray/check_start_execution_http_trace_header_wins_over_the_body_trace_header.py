"""start-execution-http-trace-header-wins-over-the-body-trace-header."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-http-trace-header-wins-over-the-body-trace-header"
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


def _run_arn(ctx, execution_arn: str, machine_name: str, run_name: str) -> str:
    """The StartExecution ARN, held to arn:<partition>:states:<region>:<account>:execution:<machine>:<run>."""
    assert re.fullmatch(
        rf"arn:[\w-]+:states:{ctx.region}:{ctx.account}:execution:"
        rf"{re.escape(machine_name)}:{re.escape(run_name)}", execution_arn), (
        f"StartExecution returned an ARN not of the form "
        f"arn:<partition>:states:<region>:<account>:execution:<machine>:<run>: {execution_arn!r}"
    )
    return execution_arn


def _start_with_both(sfn, machine_arn: str, name: str, header_root: str, body_root: str) -> str:
    """StartExecution carrying one Root in the X-Amzn-Trace-Id header and another in the body."""

    def add_header(request, **_):
        request.headers["X-Amzn-Trace-Id"] = f"Root={header_root};Sampled=1"

    sfn.meta.events.register("before-sign.sfn.StartExecution", add_header)
    try:
        return sfn.start_execution(
            stateMachineArn=machine_arn, name=name,
            input=json.dumps({"order": 7}), traceHeader=f"Root={body_root};Sampled=1",
        )["executionArn"]
    finally:
        sfn.meta.events.unregister("before-sign.sfn.StartExecution", add_header)


def _traced_run(ctx, sfn, machine_name: str, machine_arn: str, body_ids: list[str]) -> tuple[str, str, dict]:
    """Start with two fresh trace ids; a run whose Task the new role's grant has not yet reached
    is retried with new ids, so the asserted trace is one whose writes were allowed. Every body id
    sent is appended to ``body_ids``."""
    for attempt in range(6):
        header_root, body_root = _new_trace_id(), _new_trace_id()
        body_ids.append(body_root)
        run_name = ctx.unique_name("traced-run-")
        arn = _run_arn(ctx, _start_with_both(sfn, machine_arn, run_name, header_root, body_root),
                       machine_name, run_name)
        desc = _finished(sfn, arn)
        if desc["status"] == "SUCCEEDED" or not _role_not_ready(desc):
            return header_root, body_root, desc
        time.sleep(min(2 ** attempt, 15))
    return header_root, body_root, desc


def _body_only_run(ctx, sfn, machine_name: str, machine_arn: str) -> tuple[str, dict]:
    """The twin control: the same machine started with only a body traceHeader."""
    root = _new_trace_id()
    run_name = ctx.unique_name("twin-run-")
    arn = _run_arn(ctx, sfn.start_execution(
        stateMachineArn=machine_arn, name=run_name,
        input=json.dumps({"order": 7}), traceHeader=f"Root={root};Sampled=1",
    )["executionArn"], machine_name, run_name)
    return root, _finished(sfn, arn)


def _traces_under(xray, trace_ids: list[str]) -> list[dict]:
    """Every trace X-Ray holds under any of ``trace_ids``, read five ids to a request."""
    return [t for i in range(0, len(trace_ids), 5)
            for t in xray.batch_get_traces(TraceIds=trace_ids[i:i + 5])["Traces"]]


def _wait_budget(ctx) -> float:
    """Seconds a trace wait may take, leaving a minute of the check's budget for cleanup."""
    left = ctx.time_left()
    return _TRACE_DEADLINE_S if left is None else max(5.0, min(_TRACE_DEADLINE_S, left - 60.0))


def _machine_segments(ctx, xray, trace_id: str, name: str) -> list[dict]:
    """Poll BatchGetTraces until the trace holds the state machine's own segment."""
    budget = _wait_budget(ctx)
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        traces = _traces_under(xray, [trace_id])
        docs = [json.loads(s["Document"]) for t in traces for s in t.get("Segments", [])]
        own = [d for d in docs if d.get("name") == name and d.get("origin") == _ORIGIN]
        if own:
            return own
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no {_ORIGIN} segment named after the state machine reached trace {trace_id} "
                f"within {budget:.0f} s; segments seen: {[(d.get('name'), d.get('origin')) for d in docs]!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _summarised(ctx, xray, name: str, since: float, wanted: set[str]) -> set[str]:
    """Trace ids GetTraceSummaries lists for the state machine since ``since``, polled until it lists ``wanted``."""
    expression = f'service(id(name: "{name}", type: "{_ORIGIN}"))'
    budget = _wait_budget(ctx)
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        seen: set[str] = set()
        kwargs = {"StartTime": since - 60.0, "EndTime": time.time() + 60.0, "FilterExpression": expression}
        for _ in range(10):
            page = xray.get_trace_summaries(**kwargs)
            seen.update(s["Id"] for s in page.get("TraceSummaries", []))
            if not page.get("NextToken"):
                break
            kwargs["NextToken"] = page["NextToken"]
        if wanted <= seen:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GetTraceSummaries for the state machine listed {sorted(seen)!r} after {budget:.0f} s, "
                f"missing {sorted(wanted - seen)!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """When StartExecution carries a trace id in both the X-Amzn-Trace-Id header and the body
    traceHeader, the header's id wins: the execution's trace lands there and none under the body's,
    while a twin execution given only a body traceHeader is traced under that body id.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_StartExecution.html
    """
    sfn = ctx.client("stepfunctions")
    xray = ctx.client("xray")
    role_arn = _role(ctx, ctx.client("iam"))
    name, machine_arn = _machine(ctx, sfn, role_arn)

    since = time.time()
    body_ids: list[str] = []
    header_root, body_root, desc = _traced_run(ctx, sfn, name, machine_arn, body_ids)
    assert desc["status"] == "SUCCEEDED", (
        f"the traced execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    echoed = _ROOT.search(desc.get("traceHeader") or "")
    assert echoed is not None, f"DescribeExecution carried no Root trace id: {desc.get('traceHeader')!r}"
    assert echoed.group(1) == header_root, (
        f"DescribeExecution reports Root {echoed.group(1)!r}; the header carried {header_root!r} "
        f"and the body {body_root!r}"
    )

    # Twin control in the same instant: a body traceHeader alone is honoured on this machine.
    twin_root, twin = _body_only_run(ctx, sfn, name, machine_arn)
    closed = time.monotonic()
    assert twin["status"] == "SUCCEEDED", (
        f"the body-only execution ended {twin['status']!r}: {twin.get('error')!r} {twin.get('cause')!r}"
    )
    twin_echo = _ROOT.search(twin.get("traceHeader") or "")
    assert twin_echo is not None and twin_echo.group(1) == twin_root, (
        f"the body-only execution reports traceHeader {twin.get('traceHeader')!r}; its body supplied {twin_root!r}"
    )

    for root in (header_root, twin_root):
        segments = _machine_segments(ctx, xray, root, name)
        trace_ids = {s.get("trace_id") for s in segments}
        assert trace_ids == {root}, f"the state machine's segments carry trace ids {sorted(trace_ids)!r}, not {root!r}"

    # Independent view: the state machine's trace summaries list both delivered ids and no body id
    # that a header overrode.
    listed = _summarised(ctx, xray, name, since, {header_root, twin_root})
    latency = time.monotonic() - closed
    overridden = sorted(listed & set(body_ids))
    assert overridden == [], f"GetTraceSummaries lists the overridden body trace ids {overridden!r}"

    # The twin's trace shows the body path delivers on this machine; the overridden ids are then
    # held absent for three times as long as both traces took to be summarised.
    window = max(5.0, 3.0 * latency)
    deadline = time.monotonic() + window
    stray: list[dict] = []
    pause = 2.0
    while True:
        stray.extend(_traces_under(xray, body_ids))
        if stray or time.monotonic() >= deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)
    assert stray == [], (
        f"X-Ray holds {len(stray)} trace(s) under the body traceHeader ids {body_ids!r}, "
        f"which the header's id should have overridden: {stray!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
