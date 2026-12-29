"""start-sync-execution-unsampled-trace-header-records-no-trace-beside-a-sampled-run."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-sync-execution-unsampled-trace-header-records-no-trace-beside-a-sampled-run"
GROUP = "tracing"
SERVICES = ["stepfunctions", "xray"]

_MACHINE_ORIGIN = "AWS::StepFunctions::StateMachine"
_NOT_YET_ASSUMABLE = "is not authorized to assume the provided role"
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_PUBLISH = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
        "xray:PutTraceSegments", "xray:PutTelemetryRecords",
        "xray:GetSamplingRules", "xray:GetSamplingTargets"]}],
}
# The Task runs under the execution role, so its success shows the role was assumed.
_FLOW = {
    "StartAt": "Identify",
    "States": {"Identify": {"Type": "Task",
                            "Resource": "arn:aws:states:::aws-sdk:sts:getCallerIdentity",
                            "Parameters": {}, "ResultSelector": {"id.$": "$.Account"},
                            "ResultPath": "$.who", "End": True}},
}


def _teardown(undo, *not_found: str):
    """Call ``undo``; the listed not-found codes mean the resource is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _trace_id() -> str:
    return f"1-{int(time.time()):08x}-{secrets.token_hex(12)}"


def _remove_machine(sfn, arn: str) -> None:
    """Delete the machine, then wait for it to be DELETING or gone before its role goes."""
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


def _express_machine(ctx, iam, sfn) -> tuple[str, str]:
    role = ctx.unique_name("sim2real-xsvc-unsampled-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="publish", PolicyDocument=json.dumps(_PUBLISH))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="publish"), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-unsampled-")
    delay = 2.0
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, type="EXPRESS", definition=json.dumps(_FLOW),
                tracingConfiguration={"enabled": True}, tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # A just-created role is refused until it propagates.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
            continue
        ctx.on_cleanup(lambda a=arn: _remove_machine(sfn, a))
        return name, arn
    raise AssertionError("unreachable")


def _run(ctx, sfn, arn: str, header: str, label: str) -> dict:
    """A synchronous run that must succeed, repeated only while the role cannot be assumed."""
    delay = 2.0
    for attempt in range(8):
        reply = sfn.start_sync_execution(
            stateMachineArn=arn, input=json.dumps({"label": label}), traceHeader=header)
        if _NOT_YET_ASSUMABLE not in (reply.get("cause") or "") or attempt == 7:
            break
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    assert reply["status"] == "SUCCEEDED", (
        f"the {label} run ended {reply['status']!r}: {reply.get('error')!r} {reply.get('cause')!r}"
    )
    assert json.loads(reply["output"]) == {"label": label, "who": {"id": ctx.account}}, (
        f"the {label} run's output was {reply.get('output')!r}"
    )
    return reply


def _machine_docs(xray, trace_id: str, name: str) -> list[dict]:
    """The named machine's segment documents in one trace, possibly none yet."""
    traces = xray.batch_get_traces(TraceIds=[trace_id])["Traces"]
    docs = [json.loads(s["Document"]) for t in traces for s in t.get("Segments", [])]
    return [d for d in docs if d.get("origin") == _MACHINE_ORIGIN and d.get("name") == name]


def _await_docs(ctx, xray, trace_id: str, name: str) -> tuple[float, list[dict]]:
    """``(seconds, docs)`` once the machine's segment for ``trace_id`` is retrievable."""
    left = ctx.time_left()
    budget = 420.0 if left is None else max(5.0, min(420.0, left - 120.0))
    start = time.monotonic()
    while True:
        docs = _machine_docs(xray, trace_id, name)
        if docs:
            return time.monotonic() - start, docs
        if time.monotonic() - start > budget:
            raise AssertionError(f"no segment of {name!r} in trace {trace_id!r} within {budget:.0f} s")
        time.sleep(2)


def _seen_over(xray, trace_id: str, name: str, latency_s: float) -> list[dict]:
    """Every segment of the machine under ``trace_id`` over ``max(10 s, 3 x latency)``."""
    deadline = time.monotonic() + max(10.0, 3.0 * latency_s)
    seen: list[dict] = []
    while True:
        seen.extend(_machine_docs(xray, trace_id, name))
        if time.monotonic() >= deadline:
            return seen
        time.sleep(2)


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A synchronous Express run whose body traceHeader says Sampled=0 records no X-Ray trace under
    its root, while a Sampled=1 run on the same machine does, and that root traces once sampled.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-xray-tracing.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    xray = ctx.client("xray")
    name, arn = _express_machine(ctx, iam, sfn)

    sampled_root = _trace_id()
    _run(ctx, sfn, arn, f"Root={sampled_root};Sampled=1", "sampled")
    unsampled_root = _trace_id()
    _run(ctx, sfn, arn, f"Root={unsampled_root};Sampled=0", "unsampled")

    latency_s, docs = _await_docs(ctx, xray, sampled_root, name)
    assert {d.get("trace_id") for d in docs} == {sampled_root}, (
        f"the sampled run's segments carry trace ids {sorted({str(d.get('trace_id')) for d in docs})!r}"
    )

    seen = _seen_over(xray, unsampled_root, name, latency_s)
    assert seen == [], (
        f"{len(seen)} segment(s) of the Sampled=0 run were recorded under {unsampled_root!r}: {seen!r}"
    )

    _run(ctx, sfn, arn, f"Root={unsampled_root};Sampled=1", "resampled")
    _, later = _await_docs(ctx, xray, unsampled_root, name)
    assert {d.get("trace_id") for d in later} == {unsampled_root}, (
        f"the resampled run's segments carry trace ids {sorted({str(d.get('trace_id')) for d in later})!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
