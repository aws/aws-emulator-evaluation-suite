"""state-machine-role-without-invoke-permission-denied."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "state-machine-role-without-invoke-permission-denied"
GROUP = "authorization"
SERVICES = ['lambda', 'stepfunctions']

_TAGS = {"sim2real:managed": "true", "sim2real": "sfn-role-missing-invoke-denied"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]
_SFN_TAGLIST = [{"key": k, "value": v} for k, v in _TAGS.items()]

_OK_SRC = (
    "def handler(event, context):\n"
    "    return {'ok': True, 'echo': event}\n"
)

_TASK_STATE = "InvokeProcessingLambda"
_DENIED_CAUSE_NEEDLE = "is not authorized to perform: lambda:InvokeFunction"

#: The Retry block CDK's `tasks.LambdaInvoke` attaches by default. ErrorEquals names the code an
#: IAM denial surfaces as, so a permanent authorization failure is indistinguishable, by the retrier,
#: from a transient one: it should still burn every attempt before giving up.
_RETRY_INTERVAL_S = 2
_RETRY_MAX_ATTEMPTS = 2
_RETRY_BACKOFF_RATE = 2.0
_RETRY_ATTEMPTS_TOTAL = _RETRY_MAX_ATTEMPTS + 1


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=1.0, description="condition"):
    """Bounded poll on an OBSERVABLE condition — never a fixed sleep standing in for a wait."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _zip_handler(src: str) -> bytes:
    """One-file deployment package built in memory — no host tooling, no temp files."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("handler.py", src)
    return buf.getvalue()


def _make_role(ctx, iam, service, statements):
    """One role trusted by one AWS service with one inline policy; cleanups registered LIFO."""
    name = ctx.unique_name("sim2real-scn-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=_TAGLIST,
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": statements}))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"))
    return arn


_FN_CREATE_TIMEOUT_S = 240


def _create_function(ctx, lam, src, role_arn):
    """Create an inline-source function, retrying the wait at FIRST USE of a fresh role.

    `create_function` immediately after `create_role` fails `InvalidParameterValueException: The
    role defined for the function cannot be assumed by Lambda` until the role's trust propagates.
    """
    name = ctx.unique_name("sim2real-scn-fn-")
    deadline = time.monotonic() + _FN_CREATE_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="handler.handler", Code={"ZipFile": _zip_handler(src)},
                Timeout=20, Tags=_TAGS,
            )["FunctionArn"]
            # ORDER IS LOAD-BEARING. on_cleanup is LIFO, so the group's reap is registered FIRST
            # and pops LAST: the function is deleted before the group, which is the only ordering
            # under which the group can stay deleted.
            ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{name}"))
            ctx.on_cleanup(lambda: lam.delete_function(FunctionName=name))
            lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
            return name, arn
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "InvalidParameterValueException":
                raise
            last = exc.response.get("Error", {})
            time.sleep(5.0)
    raise AssertionError(
        f"no Lambda became creatable within {_FN_CREATE_TIMEOUT_S}s; last error {last!r}"
    )


def _reap_log_group(ctx, name: str, *, reads: int = 4, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group `name` until `reads` consecutive reads find it gone.

    One `delete_log_group` is one round, not a teardown: a stream buffered by an invocation that
    already returned can flush after the delete and recreate the group. Raises if it is still
    coming back when `budget_s` runs out, rather than pretend it converged.
    """
    logs = ctx.client("logs")
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        exists = any(
            g["logGroupName"] == name
            for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name)
            for g in page.get("logGroups") or []
        )
        if exists:
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group {name!r} still coming back after {budget_s}s of deletes; "
                    f"{absent} clean read(s) so far"
                )
            time.sleep(interval_s)


def _asl(target_arn: str, *, retry: bool) -> str:
    """One LambdaInvoke task. `retry` attaches the Retry block CDK emits by default for it."""
    state = {"Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
             "Parameters": {"FunctionName": target_arn, "Payload.$": "$"}, "End": True}
    if retry:
        state["Retry"] = [{"ErrorEquals": ["Lambda.AWSLambdaException"],
                           "IntervalSeconds": _RETRY_INTERVAL_S,
                           "MaxAttempts": _RETRY_MAX_ATTEMPTS,
                           "BackoffRate": _RETRY_BACKOFF_RATE}]
    return json.dumps({"StartAt": _TASK_STATE, "States": {_TASK_STATE: state}})


def _create_state_machine(ctx, sfn, definition, role_arn):
    name = ctx.unique_name("sim2real-scn-sm-")
    arn = sfn.create_state_machine(name=name, definition=definition, roleArn=role_arn,
                                  type="STANDARD", tags=_SFN_TAGLIST)["stateMachineArn"]
    ctx.on_cleanup(lambda: sfn.delete_state_machine(stateMachineArn=arn))
    return name, arn


def _run_to_terminal(sfn, sm_arn, *, payload='{"executionType": "scheduled"}'):
    """Start one execution and poll to a TERMINAL status. The path there is a race; the end is a fact."""
    ex = sfn.start_execution(
        stateMachineArn=sm_arn,
        name="sim2real-x-" + uuid.uuid4().hex[:12],
        input=payload,
    )["executionArn"]
    return _poll_until(lambda: sfn.describe_execution(executionArn=ex),
                       lambda d: d["status"] != "RUNNING",
                       description=f"execution {ex} reached a terminal status")


def _history(sfn, execution_arn: str) -> list[dict]:
    """The whole history, PAGINATED and in execution order."""
    events = []
    for page in sfn.get_paginator("get_execution_history").paginate(
            executionArn=execution_arn):
        events.extend(page.get("events") or [])
    return events


def _is_assume_role_race(desc: dict) -> bool:
    """True for the create-time window in which states.amazonaws.com cannot yet assume the role —
    a trust-propagation artifact of the role's age, not the authorization denial under test."""
    return (desc["status"] == "FAILED" and desc.get("error") != "Lambda.AWSLambdaException"
            and "not authorized to assume the provided role" in (desc.get("cause") or ""))


def _run_past_assume_race(sfn, sm_arn, *, rounds=10, timeout_s=180.0):
    last = None
    for _ in range(rounds):
        last = _run_to_terminal(sfn, sm_arn)
        if not _is_assume_role_race(last):
            return last
        time.sleep(3.0)
    raise AssertionError(
        f"every one of {rounds} executions on {sm_arn!r} failed on the create-time assume-role "
        f"race; last status {last.get('status')!r}, cause {(last.get('cause') or '')[:300]!r}"
    )


@tags('axis:rejection', 'concern:negative-classes', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """A state machine whose role omits `lambda:InvokeFunction` fails every retried attempt with
    `Lambda.AWSLambdaException`, exhausting a Retry block that lists that exact code rather than
    failing fast on the permanent denial, and the task never produces output.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")

    fn_role = _make_role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": "*"}])
    _, target_arn = _create_function(ctx, lam, _OK_SRC, fn_role)
    # The two roles differ in ONE statement and nothing else.
    granted = _make_role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": target_arn}])
    denied = _make_role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"}])
    _, sm_granted = _create_state_machine(ctx, sfn, _asl(target_arn, retry=False), granted)
    _, sm_denied = _create_state_machine(ctx, sfn, _asl(target_arn, retry=True), denied)

    # POSITIVE CONTROL and trust barrier: with the statement present the task reaches the function
    # and the execution succeeds, which also clears states.amazonaws.com's own assume-role
    # propagation for a role this fresh.
    control = _poll_until(
        lambda: _run_to_terminal(sfn, sm_granted),
        lambda d: d["status"] == "SUCCEEDED",
        timeout_s=240.0, interval_s=5.0,
        description="the granted machine reached SUCCEEDED")
    assert json.loads(control["output"])["Payload"]["ok"] is True, (
        f"with lambda:InvokeFunction granted the task must reach the function and return its "
        f"payload, got output {control.get('output')!r}"
    )

    # THE DENIAL. A fresh execution can still race the DENIED role's own assume-role propagation,
    # which is a different failure from the one under test and must not be mistaken for it.
    got = _run_past_assume_race(sfn, sm_denied)
    assert got["status"] == "FAILED", (
        f"a task whose role cannot invoke the function must fail, got {got['status']!r}"
    )
    assert got["error"] == "Lambda.AWSLambdaException", (
        f"Step Functions surfaces Lambda's 403 as Lambda.AWSLambdaException, got {got['error']!r} "
        f"with cause {(got.get('cause') or '')[:200]!r}"
    )
    assert _DENIED_CAUSE_NEEDLE in (got.get("cause") or ""), (
        f"the denied task's cause must name the missing lambda:InvokeFunction grant, got "
        f"{(got.get('cause') or '')[:300]!r}"
    )
    assert "output" not in got, f"a denied execution produces no output, got {got.get('output')!r}"

    # THE RETRY BEHAVIOUR. The denied machine's Retry block names Lambda.AWSLambdaException
    # explicitly, so the retrier has no way to tell this permanent authorization failure apart from
    # a transient one — it must exhaust every attempt, each failing for the SAME reason, with real
    # elapsed time between them, rather than giving up early because the error looks unrecoverable.
    events = _history(sfn, got["executionArn"])
    task_failed = [e for e in events if e["type"] == "TaskFailed"]
    assert len(task_failed) == _RETRY_ATTEMPTS_TOTAL, (
        f"a Retry block matching Lambda.AWSLambdaException must be exhausted ({_RETRY_ATTEMPTS_TOTAL} "
        f"attempts: 1 + MaxAttempts={_RETRY_MAX_ATTEMPTS}) before the execution fails, got "
        f"{len(task_failed)} TaskFailed events: "
        f"{[e['taskFailedEventDetails'] for e in task_failed]!r}"
    )
    for event in task_failed:
        detail = event["taskFailedEventDetails"]
        assert detail["error"] == "Lambda.AWSLambdaException", (
            f"every retried attempt must fail for the SAME reason, got {detail!r}"
        )
        assert _DENIED_CAUSE_NEEDLE in detail["cause"], (
            f"every retried attempt's cause must still name the missing grant, got {detail!r}"
        )
    task_scheduled = [e for e in events if e["type"] == "TaskScheduled"]
    assert len(task_scheduled) == _RETRY_ATTEMPTS_TOTAL, (
        f"each attempt re-enters the task state once, got {len(task_scheduled)} TaskScheduled "
        f"events against {_RETRY_ATTEMPTS_TOTAL} attempts"
    )
    # Real backoff elapsed between attempts rather than an immediate re-try: IntervalSeconds then
    # IntervalSeconds * BackoffRate, with slack for scheduling jitter but not for skipping the wait.
    gaps_ms = [
        task_scheduled[i + 1]["timestamp"].timestamp() * 1000
        - task_failed[i]["timestamp"].timestamp() * 1000
        for i in range(_RETRY_MAX_ATTEMPTS)
    ]
    expected_s = [_RETRY_INTERVAL_S * (_RETRY_BACKOFF_RATE ** i) for i in range(_RETRY_MAX_ATTEMPTS)]
    for gap_ms, expected in zip(gaps_ms, expected_s):
        assert gap_ms >= expected * 1000 * 0.6, (
            f"attempt gap {gap_ms:.0f}ms is shorter than {expected * 0.6:.1f}s of the "
            f"{expected:.1f}s backoff this Retry block specifies — the backoff was not honoured: "
            f"gaps were {gaps_ms!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
