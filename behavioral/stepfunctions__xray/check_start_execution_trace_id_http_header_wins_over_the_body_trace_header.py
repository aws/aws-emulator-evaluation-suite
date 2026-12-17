"""start-execution-trace-id-http-header-wins-over-the-body-trace-header."""
from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-trace-id-http-header-wins-over-the-body-trace-header"
GROUP = "observability"
SERVICES = ["stepfunctions", "xray"]

_LABEL = [{"key": "sim2real", "value": CHECK}]
_MACHINE_ORIGIN = "AWS::StepFunctions::StateMachine"
# A new role's trust and grant reach Step Functions after CreateRole returns.
_PROPAGATION = ("AccessDenied", "not authorized to assume", "not authorized to perform: xray:",
                "security token included in the request is invalid")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _fresh_trace_id() -> str:
    """1-<epoch seconds, 8 hex>-<96 random bits, 24 hex>, the X-Ray trace id form."""
    return f"1-{int(time.time()):08x}-{os.urandom(12).hex()}"


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-sfnwin-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["xray:PutTraceSegments", "xray:PutTelemetryRecords",
                   "xray:GetSamplingRules", "xray:GetSamplingTargets",
                   "sts:GetCallerIdentity"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="trace-and-whoami",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="trace-and-whoami"),
        "NoSuchEntity"))
    return arn


def _machine(ctx, role_arn: str) -> tuple[str, str]:
    sfn = ctx.client("stepfunctions")
    name = ctx.unique_name("sim2real-xsvc-sfnwin-sm-")
    # The first Task needs the role's own X-Ray grant, so a run that starts before that grant
    # reaches Step Functions fails and is redone rather than losing its segments silently.
    definition = {"StartAt": "ReadSampling", "States": {
        "ReadSampling": {"Type": "Task", "Parameters": {}, "ResultPath": None,
                         "Resource": "arn:aws:states:::aws-sdk:xray:getSamplingRules",
                         "Next": "Identify"},
        "Identify": {"Type": "Task", "Resource": "arn:aws:states:::aws-sdk:sts:getCallerIdentity",
                     "Parameters": {}, "End": True}}}
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tracingConfiguration={"enabled": True}, tags=_LABEL,
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 15.0))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                                 "StateMachineDoesNotExist"))
        return name, arn
    raise AssertionError("unreachable")


def _finished(ctx, sfn, execution_arn: str) -> dict:
    deadline = time.monotonic() + _cap(ctx, 120.0)
    delay = 1.0
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _start(ctx, sfn, machine_arn: str, header: str) -> dict:
    """Run to a terminal state; a run lost to the new role's propagation is redone."""
    for attempt in range(8):
        started = sfn.start_execution(stateMachineArn=machine_arn, traceHeader=header)
        desc = _finished(ctx, sfn, started["executionArn"])
        if desc["status"] == "SUCCEEDED":
            return desc
        cause = desc.get("cause") or ""
        if not any(m in cause for m in _PROPAGATION) or attempt == 7:
            raise AssertionError(
                f"the execution ended {desc['status']!r}: {desc.get('error')!r} "
                f"{desc.get('cause')!r}")
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    raise AssertionError("unreachable")


def _await_machine_segment(ctx, xray, root: str, machine_name: str, since: datetime) -> list:
    """The segments under ``root`` once both reads show its state machine segment."""
    deadline = time.monotonic() + _cap(ctx, 300.0)
    delay = 2.0
    while True:
        docs = _segments(xray, root)
        indexed = root in _summary_ids(xray, machine_name, since)
        if indexed and any(d.get("origin") == _MACHINE_ORIGIN for d in docs):
            return docs
        if time.monotonic() > deadline:
            raise AssertionError(
                f"X-Ray holds no {_MACHINE_ORIGIN} segment under the sampled trace id (summary "
                f"listed: {indexed}); BatchGetTraces holds "
                f"{[(d.get('name'), d.get('origin')) for d in docs]!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)


def _held_absent(ctx, xray, root: str, machine_name: str, since: datetime,
                 window_s: float) -> tuple[list, bool]:
    """(segments BatchGetTraces shows under ``root``, whether a summary lists it) over the window."""
    deadline = time.monotonic() + _cap(ctx, window_s)
    seen: list = []
    listed = False
    delay = 2.0
    while True:
        seen.extend(_segments(xray, root))
        listed = listed or root in _summary_ids(xray, machine_name, since)
        if time.monotonic() >= deadline or seen or listed:
            return seen, listed
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)


def _summary_ids(xray, machine_name: str, since: datetime) -> set:
    """Trace ids GetTraceSummaries lists through the state machine's service node."""
    ids: set = set()
    kwargs = {"StartTime": since, "EndTime": datetime.now(timezone.utc) + timedelta(minutes=1),
              "TimeRangeType": "TraceId", "FilterExpression": f'service("{machine_name}")'}
    for _ in range(10):
        page = xray.get_trace_summaries(**kwargs)
        ids.update(t["Id"] for t in page.get("TraceSummaries", []))
        if not page.get("NextToken"):
            break
        kwargs["NextToken"] = page["NextToken"]
    return ids


def _segments(xray, root: str) -> list:
    traces = xray.batch_get_traces(TraceIds=[root])["Traces"]
    return [json.loads(s["Document"]) for t in traces if t["Id"] == root for s in t["Segments"]]


def _start_with_http_header(ctx, sfn, machine_arn: str, http_header: str, body: str) -> dict:
    """StartExecution carrying ``http_header`` as X-Amzn-Trace-Id and ``body`` as traceHeader."""

    def add_header(request, **_kwargs):
        request.headers["X-Amzn-Trace-Id"] = http_header

    sfn.meta.events.register("before-sign.sfn.StartExecution", add_header)
    try:
        return _start(ctx, sfn, machine_arn, body)
    finally:
        sfn.meta.events.unregister("before-sign.sfn.StartExecution", add_header)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With both an X-Amzn-Trace-Id header and a body traceHeader, Step Functions traces the run
    under the header's root and records nothing under the body's root until it is sent alone.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-xray-tracing.html
    """
    sfn = ctx.client("stepfunctions")
    xray = ctx.client("xray")
    role_arn = _role(ctx)
    machine_name, machine_arn = _machine(ctx, role_arn)

    since = datetime.now(timezone.utc) - timedelta(minutes=2)
    header_root = _fresh_trace_id()
    body_root = _fresh_trace_id()
    http_header = f"Root={header_root};Sampled=1"
    body_header = f"Root={body_root};Sampled=1"
    started = time.monotonic()
    both = _start_with_http_header(ctx, sfn, machine_arn, http_header, body_header)
    assert both.get("traceHeader") == http_header, (
        f"DescribeExecution reports traceHeader {both.get('traceHeader')!r}; the run carried "
        f"{http_header!r} as its HTTP header and {body_header!r} in its body")

    docs = _await_machine_segment(ctx, xray, header_root, machine_name, since)
    latency_s = time.monotonic() - started
    names = {d.get("name") for d in docs if d.get("origin") == _MACHINE_ORIGIN}
    assert names == {machine_name}, (
        f"the header's root holds state machine segments named {sorted(map(str, names))!r}")

    # Both roots were sent in one request, so a segment under the body's root would be written by
    # the same run on the same path; latency_s spans that run from StartExecution until the
    # header's root was readable on both reads, and absence is held for three times as long.
    stray, listed = _held_absent(ctx, xray, body_root, machine_name, since,
                                 max(10.0, 3.0 * latency_s))
    assert stray == [], (
        f"{len(stray)} segment(s) reached X-Ray under the body's root, which the header "
        f"overrode: {[(d.get('name'), d.get('origin')) for d in stray]!r}")
    assert not listed, (
        "GetTraceSummaries lists the body's root through the state machine, which the header "
        "overrode")

    alone = _start(ctx, sfn, machine_arn, body_header)
    assert alone.get("traceHeader") == body_header, (
        f"sent alone, the body header reads back as {alone.get('traceHeader')!r}")
    body_docs = _await_machine_segment(ctx, xray, body_root, machine_name, since)
    body_names = {d.get("name") for d in body_docs if d.get("origin") == _MACHINE_ORIGIN}
    assert body_names == {machine_name}, (
        f"sent alone, the body's root holds segments named {sorted(map(str, body_names))!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
