"""tool-call-code-evaluator-fans-out-one-lambda-call-per-target-span."""
from __future__ import annotations

import io
import json
import secrets
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tool-call-code-evaluator-fans-out-one-lambda-call-per-target-span"
GROUP = "code-based-evaluator"
SERVICES = ["bedrock-agentcore", "lambda"]

# The label names the span ids this one invocation was asked to judge.
_JUDGE = '''
import json


def judge(event, context):
    target = event.get("evaluationTarget") or {}
    picked = target.get("spanIds") or []
    return {
        "label": "tool:" + ",".join(picked),
        "value": float(len(picked)),
        "explanation": json.dumps({
            "level": event.get("evaluationLevel"),
            "spans": picked,
            "traceKey": "traceIds" in target,
        }),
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
    role = ctx.unique_name("sim2real-xsvc-spanfan-role-")[:64]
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
    fn = ctx.unique_name("sim2real-xsvc-spanfan-")[:64]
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


def _tool_evaluator(ctx, ctl, fn_arn: str) -> str:
    """A TOOL_CALL-level code-based evaluator over ``fn_arn``, ACTIVE, with its delete registered."""
    made = ctl.create_evaluator(
        evaluatorName=f"sim2real_spanfan_{uuid.uuid4().hex[:12]}",
        level="TOOL_CALL",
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


def _status(ctl, evaluator_id: str) -> str:
    try:
        return ctl.get_evaluator(evaluatorId=evaluator_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _span(session: str, trace: str, span: str, parent: str | None, offset_ms: int, kind: str,
          extra: dict) -> dict:
    """One span of the session; ``kind`` is its gen_ai operation name."""
    began = 1_760_000_000_000_000_000 + offset_ms * 1_000_000
    item = {
        "traceId": trace,
        "spanId": span,
        "name": f"{kind} {extra.get('gen_ai.tool.name', 'desk_agent')}",
        "kind": "INTERNAL",
        "scope": {"name": "strands-agents"},
        "startTimeUnixNano": began,
        "endTimeUnixNano": began + 400_000_000,
        "status": {"code": "OK"},
        "attributes": {"gen_ai.operation.name": kind, "session.id": session, **extra},
    }
    if parent:
        item["parentSpanId"] = parent
    return item


def _tool(session: str, trace: str, span: str, parent: str, offset_ms: int, tool: str) -> dict:
    return _span(session, trace, span, parent, offset_ms, "execute_tool",
                 {"gen_ai.tool.name": tool, "gen_ai.tool.call.id": f"call-{span}"})


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Evaluate targeting two of three tool spans runs a TOOL_CALL code evaluator's Lambda once per
    targeted span, each call naming only its span, and returns one result per span.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    ctl, rt = ctx.client("bedrock-agentcore-control"), ctx.client("bedrock-agentcore")

    fn_arn = _judge_function(ctx, iam, lam, logs)
    evaluator_id = _tool_evaluator(ctx, ctl, fn_arn)

    session = f"desk-{uuid.uuid4().hex}"
    early, late = secrets.token_hex(16), secrets.token_hex(16)
    root_a, root_b = secrets.token_hex(8), secrets.token_hex(8)
    lookup, refund, notify = (secrets.token_hex(8) for _ in range(3))
    trace_of = {lookup: early, refund: early, notify: late}
    agent = {"gen_ai.agent.name": "desk_agent"}
    spans = [
        _span(session, early, root_a, None, 0, "invoke_agent", agent),
        _tool(session, early, lookup, root_a, 100, "lookup_order"),
        _tool(session, early, refund, root_a, 600, "issue_refund"),
        _span(session, late, root_b, None, 5000, "invoke_agent", agent),
        _tool(session, late, notify, root_b, 5100, "notify_customer"),
    ]

    answer = None
    for attempt in range(8):
        try:
            answer = rt.evaluate(
                evaluatorId=evaluator_id,
                evaluationInput={"sessionSpans": spans},
                evaluationTarget={"spanIds": [lookup, notify]},
            )
            break
        except ClientError as exc:
            # The service's grant to the new function can take a moment to apply.
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            time.sleep(min(2 ** attempt, 15))
    assert answer is not None, "Evaluate stayed AccessDenied against the evaluator's own function"

    results = answer["evaluationResults"]
    by_span = {r["context"]["spanContext"].get("spanId"): r for r in results}
    assert len(results) == 2 and set(by_span) == {lookup, notify}, (
        f"expected one result for each targeted tool span; results covered spans "
        f"{[r['context']['spanContext'].get('spanId') for r in results]!r}"
    )
    assert refund not in by_span, f"the untargeted tool span was scored: {by_span.get(refund)!r}"
    for span in (lookup, notify):
        got = by_span[span]
        assert "errorCode" not in got, f"the result for a targeted span was an error: {got!r}"
        assert got.get("label") == f"tool:{span}", (
            f"the Lambda call behind this span's result had label {got.get('label')!r}, expected it "
            f"to be asked about exactly that one span"
        )
        assert got.get("value") == 1.0, f"the call judged {got.get('value')!r} spans, expected 1.0"
        seen = json.loads(got.get("explanation") or "{}")
        # The tool-level payload names the span alone; its trace comes back on the result.
        want = {"level": "TOOL_CALL", "spans": [span], "traceKey": False}
        assert seen == want, f"the Lambda payload for this span reported {seen!r}, expected {want!r}"
        ctx_ = got["context"]["spanContext"]
        assert (ctx_.get("traceId"), ctx_.get("sessionId")) == (trace_of[span], session), (
            f"the result for a tool span named trace and session {ctx_!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
