"""code-evaluator-span-level-reference-input-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-evaluator-span-level-reference-input-rejected"
GROUP = "evaluations"
SERVICES = ["bedrock-agentcore", "lambda"]
# A custom evaluator's identifier grammar from the service model.
_EVALUATOR_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}")

# The judge logs the request's run marker on every invocation, so a marker missing from its log
# group proves the function was never called for that request.
_JUDGE = '''
import json


def judge(event, context):
    refs = event.get("evaluationReferenceInputs") or []
    marks = sorted(
        (r.get("expectedResponse") or {}).get("text")
        or ((r.get("assertions") or [{}])[0]).get("text")
        for r in refs
    )
    run_marks = [m for m in marks if m.startswith("run-")]
    print("judged " + " ".join(run_marks))
    target = (event.get("evaluationTarget") or {}).get("spanIds")
    detail = {"level": event.get("evaluationLevel"), "marks": marks, "target": target}
    return {"label": "PASS", "value": 1.0, "explanation": json.dumps(detail)}
'''


def _bounded(ctx, cap: float, floor: float = 15.0) -> float:
    left = ctx.time_left()
    return max(floor, cap if left is None else min(cap, left - 60.0))


def _missing_ok(undo, *codes: str):
    """Cleanup that treats only the named not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _purge_group(logs, group: str, budget_s: float) -> None:
    """Delete ``group`` until three consecutive reads miss it; raise if it keeps reappearing."""
    end = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        if any(
            g["logGroupName"] == group
            for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        ):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > end:
                raise AssertionError(f"{group!r} still reappearing after {budget_s:.0f}s")
            time.sleep(2)


def _judge_function(ctx, iam, lam, logs) -> tuple[str, str]:
    """A logging evaluator function: (function ARN, its log group)."""
    fn = ctx.unique_name("sim2real-xsvc-judge-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _purge_group(logs, group, 120.0))
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    role = ctx.unique_name("sim2real-xsvc-judge-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_missing_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="write-own-log",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                        "Resource": (
                            f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"
                        ),
                    }
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _missing_ok(lambda: iam.delete_role_policy(RoleName=role, PolicyName="write-own-log"),
                    "NoSuchEntity")
    )
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("judge.py", _JUDGE)
    end = time.monotonic() + _bounded(ctx, 90.0)
    pause = 1.0
    while True:
        try:
            fn_arn = lam.create_function(
                FunctionName=fn,
                Runtime="python3.13",
                Role=role_arn,
                Handler="judge.judge",
                Code={"ZipFile": archive.getvalue()},
                Timeout=30,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # Lambda refuses an execution role IAM has not propagated yet.
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            if time.monotonic() > end:
                raise AssertionError(f"the judge's role never became assumable: {err!r}")
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    ctx.on_cleanup(_missing_ok(lambda: lam.delete_function(FunctionName=fn),
                               "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 45}
    )
    lam.add_permission(
        FunctionName=fn,
        StatementId="evaluations-invoke",
        Action="lambda:InvokeFunction",
        Principal="bedrock-agentcore.amazonaws.com",
        SourceAccount=ctx.account,
    )
    return fn_arn, group


def _tool_call_evaluator(ctx, ctl, fn_arn: str) -> str:
    made = ctl.create_evaluator(
        evaluatorName=("sim2real_toolcall_" + ctx.unique_name("")).replace("-", "_")[:48],
        level="TOOL_CALL",
        evaluatorConfig={
            "codeBased": {"lambdaConfig": {"lambdaArn": fn_arn, "lambdaTimeoutInSeconds": 30}}
        },
        tags={"sim2real": CHECK},
    )
    eid = made["evaluatorId"]

    def drop() -> None:
        try:
            ctl.delete_evaluator(evaluatorId=eid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        end = time.monotonic() + 120.0
        while True:
            try:
                ctl.get_evaluator(evaluatorId=eid)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > end:
                raise AssertionError("evaluator still readable 120 s after its delete")
            time.sleep(2)

    ctx.on_cleanup(drop)
    assert _EVALUATOR_ID.fullmatch(eid), (
        f"CreateEvaluator returned an evaluatorId of {len(eid)} characters outside the custom "
        "evaluator grammar"
    )
    end = time.monotonic() + _bounded(ctx, 120.0)
    status = made["status"]
    while status != "ACTIVE":
        assert status in ("CREATING", "UPDATING"), f"evaluator settled at {status!r}"
        if time.monotonic() > end:
            raise AssertionError(f"evaluator still {status!r} at the deadline")
        time.sleep(2)
        status = ctl.get_evaluator(evaluatorId=eid)["status"]
    return eid


def _tool_span(trace: str, span: str, parent: str | None, session: str, start: int,
               tool: str | None) -> dict:
    attrs = {"session.id": session,
             "gen_ai.operation.name": "execute_tool" if tool else "invoke_agent"}
    if tool:
        attrs["gen_ai.tool.name"] = tool
    out = {
        "traceId": trace,
        "spanId": span,
        "name": f"execute_tool {tool}" if tool else "invoke_agent LedgerAgent",
        "kind": "INTERNAL",
        "startTimeUnixNano": start,
        "endTimeUnixNano": start + 300_000_000,
        "attributes": attrs,
        "status": {"code": "OK"},
        "scope": {"name": "strands-agents"},
    }
    if parent:
        out["parentSpanId"] = parent
    return out


def _error(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected Evaluate to be refused, it returned {got!r}")


def _judged(logs, group: str, mark: str) -> list:
    pages = logs.get_paginator("filter_log_events").paginate(
        logGroupName=group, filterPattern=f'"{mark}"'
    )
    return [e["message"] for p in pages for e in p.get("events", [])]


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Evaluate on a TOOL_CALL code-based evaluator refuses a reference input whose context names a
    spanId, without invoking the function; the same input scoped to its trace is evaluated.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    fn_arn, group = _judge_function(ctx, iam, lam, logs)
    evaluator = _tool_call_evaluator(ctx, ctl, fn_arn)

    token = ctx.unique_name("")
    session = f"ledger-{token}"
    trace = "4d" * 15 + "0d"
    root, fetch, post = "4d4d4d4d4d4d4d00", "4d4d4d4d4d4d4d01", "4d4d4d4d4d4d4d02"
    t0 = int(time.time() * 1_000_000_000)
    spans = {
        "sessionSpans": [
            _tool_span(trace, root, None, session, t0, None),
            _tool_span(trace, fetch, root, session, t0 + 100_000_000, "fetch_balance"),
            _tool_span(trace, post, root, session, t0 + 200_000_000, "post_entry"),
        ]
    }

    def references(mark: str, with_span: bool) -> list:
        scoped = {"sessionId": session, "traceId": trace}
        if with_span:
            scoped["spanId"] = fetch
        return [
            {"context": {"spanContext": {"sessionId": session}}, "assertions": [{"text": mark}]},
            {"context": {"spanContext": scoped}, "expectedResponse": {"text": f"fetch-{token}"}},
        ]

    # Positive control: the legal neighbour, the same ground truth scoped to its trace.
    served_mark = f"run-served-{token}"
    results = agentcore.evaluate(
        evaluatorId=evaluator,
        evaluationInput=spans,
        evaluationTarget={"spanIds": [fetch]},
        evaluationReferenceInputs=references(served_mark, with_span=False),
    )["evaluationResults"]
    assert len(results) == 1 and "errorCode" not in results[0], (
        f"the trace-scoped request did not evaluate cleanly: {results!r}"
    )
    detail = json.loads(results[0]["explanation"])
    assert detail["level"] == "TOOL_CALL" and detail["target"] == [fetch], (
        f"the function saw level {detail['level']!r} and target {detail['target']!r}"
    )
    assert detail["marks"] == [served_mark], (
        f"the function received ground truth {detail['marks']!r}, expected only the "
        f"session-level entry, the trace-scoped one not matching a span"
    )
    start = time.monotonic()
    end = start + _bounded(ctx, 120.0)
    while not _judged(logs, group, served_mark):
        if time.monotonic() > end:
            raise AssertionError("the evaluated request's marker never reached the judge's log")
        time.sleep(1)
    latency = time.monotonic() - start

    refused_mark = f"run-refused-{token}"
    got = _error(
        lambda: agentcore.evaluate(
            evaluatorId=evaluator,
            evaluationInput=spans,
            evaluationTarget={"spanIds": [fetch]},
            evaluationReferenceInputs=references(refused_mark, with_span=True),
        )
    )
    assert got == (
        "ValidationException",
        "Invalid evaluation reference input at index 1. Span-level reference inputs are not "
        "currently supported. Remove the spanId from the context, or use a session-level or "
        "trace-level context.",
    ), f"span-scoped reference input answered {got!r}"

    # The refusal is synchronous; absence is held for three times the served marker's log latency.
    hold = time.monotonic() + max(10.0, 3.0 * latency)
    leaked: list = []
    while time.monotonic() < hold:
        leaked.extend(_judged(logs, group, refused_mark))
        time.sleep(2)
    assert leaked == [], f"the refused request still invoked the evaluator function: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
