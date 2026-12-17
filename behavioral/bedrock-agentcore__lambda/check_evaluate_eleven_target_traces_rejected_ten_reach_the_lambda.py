"""evaluate-eleven-target-traces-rejected-ten-reach-the-lambda."""
from __future__ import annotations

import io
import json
import secrets
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "evaluate-eleven-target-traces-rejected-ten-reach-the-lambda"
GROUP = "code-based-evaluator"
SERVICES = ["bedrock-agentcore", "lambda"]

# The label names the trace ids this one invocation was asked to judge.
_JUDGE = '''
import json


def judge(event, context):
    target = event.get("evaluationTarget") or {}
    traces = target.get("traceIds") or []
    return {
        "label": "judged:" + ",".join(traces),
        "value": float(len(traces)),
        "explanation": json.dumps({"level": event.get("evaluationLevel"), "traces": traces}),
    }
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _until(ctx, read, ok, what: str, wait_s: float, *, teardown: bool = False):
    """Read until ``ok`` accepts the value; raise with the last value once the time is spent.

    A teardown wait keeps its full bound: it runs after the body's time is spent.
    """
    left = None if teardown else ctx.time_left()
    stop = time.monotonic() + (wait_s if left is None else max(15.0, min(wait_s, left - 60.0)))
    value = read()
    while not ok(value):
        if time.monotonic() > stop:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _judge_function(ctx, iam, lam, logs) -> str:
    """A Lambda judge that only Bedrock AgentCore in this account may invoke; returns its ARN."""
    role = ctx.unique_name("sim2real-xsvc-tencap-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("judge.py", _JUDGE)
    fn = ctx.unique_name("sim2real-xsvc-tencap-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    arn = None
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="judge.judge",
                Code={"ZipFile": archive.getvalue()}, Timeout=20, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            time.sleep(min(2 ** attempt, 10))
    assert arn, "CreateFunction kept refusing the new execution role"
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    state = _until(ctx, lambda: lam.get_function_configuration(FunctionName=fn)["State"],
                   lambda s: s in ("Active", "Failed"), "function state", wait_s=120.0)
    assert state == "Active", f"the judge function settled {state!r}, expected 'Active'"
    lam.add_permission(
        FunctionName=fn, StatementId="agentcore-evaluations", Action="lambda:InvokeFunction",
        Principal="bedrock-agentcore.amazonaws.com", SourceAccount=ctx.account,
    )
    return arn


def _trace_evaluator(ctx, ctl, fn_arn: str) -> str:
    """A TRACE-level code-based evaluator over ``fn_arn``, ACTIVE, with its delete registered."""
    made = ctl.create_evaluator(
        evaluatorName=f"sim2real_tencap_{uuid.uuid4().hex[:12]}",
        level="TRACE",
        evaluatorConfig={"codeBased": {"lambdaConfig": {"lambdaArn": fn_arn,
                                                         "lambdaTimeoutInSeconds": 30}}},
        tags={"sim2real": CHECK},
    )
    evaluator_id = made["evaluatorId"]

    def drop() -> None:
        _until(ctx, lambda: _status(ctl, evaluator_id), lambda s: s not in ("CREATING", "UPDATING"),
               "evaluator before delete", wait_s=180.0, teardown=True)
        try:
            ctl.delete_evaluator(evaluatorId=evaluator_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _until(ctx, lambda: _status(ctl, evaluator_id), lambda s: s == "GONE", "evaluator delete", wait_s=180.0,
               teardown=True)

    ctx.on_cleanup(drop)
    status = _until(ctx, lambda: _status(ctl, evaluator_id),
                    lambda s: s in ("ACTIVE", "CREATE_FAILED"), "evaluator status", wait_s=180.0)
    assert status == "ACTIVE", f"the evaluator settled {status!r}, expected 'ACTIVE'"
    return evaluator_id


def _refusal(call) -> tuple:
    """``(code, message)`` of the refusal ``call`` raises; a success raises, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected Evaluate to be refused, it answered {answer!r}")


def _status(ctl, evaluator_id: str) -> str:
    try:
        return ctl.get_evaluator(evaluatorId=evaluator_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _turn(session: str, trace: str, order: int, question: str) -> dict:
    """One agent-invocation span: a complete turn of the session."""
    began = 1_760_000_000_000_000_000 + order * 10_000_000_000
    return {
        "traceId": trace,
        "spanId": secrets.token_hex(8),
        "name": "invoke_agent desk_agent",
        "kind": "INTERNAL",
        "scope": {"name": "strands-agents"},
        "startTimeUnixNano": began,
        "endTimeUnixNano": began + 1_500_000_000,
        "status": {"code": "OK"},
        "attributes": {
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "desk_agent",
            "session.id": session,
            "gen_ai.prompt": question,
        },
    }


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Evaluate targets at most 10 traces: ten reach a TRACE code evaluator's Lambda one call each,
    while eleven traces of the same session are refused with ValidationException.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_EvaluationTarget.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    ctl, rt = ctx.client("bedrock-agentcore-control"), ctx.client("bedrock-agentcore")

    fn_arn = _judge_function(ctx, iam, lam, logs)
    evaluator_id = _trace_evaluator(ctx, ctl, fn_arn)

    session = f"desk-{uuid.uuid4().hex}"
    traces = [secrets.token_hex(16) for _ in range(11)]
    spans = [_turn(session, t, i, f"step {i}") for i, t in enumerate(traces)]

    def ask(targets):
        return rt.evaluate(evaluatorId=evaluator_id, evaluationInput={"sessionSpans": spans},
                           evaluationTarget={"traceIds": targets})

    at_limit = None
    for attempt in range(8):
        try:
            at_limit = ask(traces[:10])
            break
        except ClientError as exc:
            # The service's grant to the new function can take a moment to apply.
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            time.sleep(min(2 ** attempt, 15))
    assert at_limit is not None, "Evaluate stayed AccessDenied against the evaluator's own function"
    labels = sorted(r.get("label") or "" for r in at_limit["evaluationResults"])
    assert labels == sorted(f"judged:{t}" for t in traces[:10]), (
        f"ten targeted traces came back as {len(labels)} results labelled {labels!r}"
    )

    got = _refusal(lambda: ask(traces))
    want = ("ValidationException", "1 validation error detected: Value at 'evaluationTarget.traceIds' "
            "failed to satisfy constraint: Member must have length less than or equal to 10")
    assert got == want, f"eleven traces were refused with {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
