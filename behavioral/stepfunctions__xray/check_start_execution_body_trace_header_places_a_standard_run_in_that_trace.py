"""start-execution-body-trace-header-places-a-standard-run-in-that-trace."""
from __future__ import annotations

import json
import os
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-body-trace-header-places-a-standard-run-in-that-trace"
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
    name = ctx.unique_name("sim2real-xsvc-sfnhdr-")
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
    name = ctx.unique_name("sim2real-xsvc-sfnhdr-sm-")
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


def _run_traced(ctx, sfn, machine_arn: str) -> tuple[str, str, dict]:
    """Start with a sampled body header; a run lost to the new role's propagation is redone."""
    for attempt in range(8):
        root = _fresh_trace_id()
        header = f"Root={root};Sampled=1"
        started = sfn.start_execution(stateMachineArn=machine_arn, traceHeader=header)
        desc = _finished(ctx, sfn, started["executionArn"])
        if desc["status"] == "SUCCEEDED":
            return root, header, desc
        cause = desc.get("cause") or ""
        if not any(m in cause for m in _PROPAGATION) or attempt == 7:
            raise AssertionError(
                f"the traced execution ended {desc['status']!r}: {desc.get('error')!r} "
                f"{desc.get('cause')!r}")
        time.sleep(min(2.0 * 2 ** attempt, 15.0))
    raise AssertionError("unreachable")


def _sdk_calls(node: dict) -> list:
    """Every AWS SDK subsegment beneath ``node``."""
    found = []
    for sub in node.get("subsegments", []):
        if sub.get("namespace") == "aws":
            found.append(sub)
        found.extend(_sdk_calls(sub))
    return found


def _segments(xray, root: str) -> list:
    traces = xray.batch_get_traces(TraceIds=[root])["Traces"]
    return [json.loads(s["Document"]) for t in traces if t["Id"] == root for s in t["Segments"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Standard execution started with a body traceHeader Root=<id>;Sampled=1 joins that trace:
    under the caller's own trace id, X-Ray holds the state machine's segment for that execution with
    each Task's SDK call (X-Ray, then STS) as a subsegment.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-xray-tracing.html
    """
    sfn = ctx.client("stepfunctions")
    xray = ctx.client("xray")
    role_arn = _role(ctx)
    machine_name, machine_arn = _machine(ctx, role_arn)

    root, header, desc = _run_traced(ctx, sfn, machine_arn)
    assert desc.get("traceHeader") == header, (
        f"DescribeExecution reports traceHeader {desc.get('traceHeader')!r}, "
        f"not the {header!r} the run was started with")

    deadline = time.monotonic() + _cap(ctx, 300.0)
    delay = 2.0
    while True:
        machine_segments = [d for d in _segments(xray, root) if d.get("origin") == _MACHINE_ORIGIN]
        calls = [c for d in machine_segments for c in _sdk_calls(d)]
        if {"GetSamplingRules", "GetCallerIdentity"} <= {c.get("aws", {}).get("operation")
                                                         for c in calls}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"X-Ray holds no {_MACHINE_ORIGIN} segment with both Tasks' SDK calls under the "
                f"caller's trace id; it holds {len(machine_segments)} state machine segment(s) "
                f"with calls {sorted(str(c.get('aws', {}).get('operation')) for c in calls)!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)

    names = {d.get("name") for d in machine_segments}
    assert names == {machine_name}, (
        f"the state machine segment is named {sorted(map(str, names))!r}, "
        "not after the state machine")
    runs = {d.get("aws", {}).get("resource_arn") for d in machine_segments}
    assert runs == {desc["executionArn"]}, (
        f"the state machine segment names {len(runs)} execution(s), not the one started with the "
        "caller's trace header")
    ops = sorted((str(c.get("name")), str(c.get("aws", {}).get("operation"))) for c in calls)
    assert ops == [("STS", "GetCallerIdentity"), ("XRay", "GetSamplingRules")], (
        f"the Tasks' SDK calls in the caller's trace are {ops!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
