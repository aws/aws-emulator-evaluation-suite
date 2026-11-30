"""code-evaluator-reference-inputs-follow-evaluation-level."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-evaluator-reference-inputs-follow-evaluation-level"
GROUP = "evaluations"
SERVICES = ["bedrock-agentcore", "lambda"]
# A custom evaluator's identifier grammar from the service model.
_EVALUATOR_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}")

# The evaluator reports exactly what it was handed, so every assertion reads the payload the
# service built for the function, not anything the caller sent back to itself.
_SCORER = '''
import json


def score(event, context):
    refs = []
    for ref in event.get("evaluationReferenceInputs") or []:
        span = (ref.get("context") or {}).get("spanContext") or {}
        if ref.get("expectedResponse"):
            mark = ref["expectedResponse"].get("text")
        else:
            mark = ((ref.get("assertions") or [{}])[0]).get("text")
        refs.append({"mark": mark, "traceId": span.get("traceId")})
    target = event.get("evaluationTarget") or {}
    report = {
        "level": event.get("evaluationLevel"),
        "refs": sorted(refs, key=lambda r: str(r["mark"])),
        "targetTraces": target.get("traceIds"),
        "spanCount": len((event.get("evaluationInput") or {}).get("sessionSpans") or []),
    }
    return {"label": "PASS", "value": 1.0, "explanation": json.dumps(report, sort_keys=True)}
'''


def _wait_budget(ctx, cap: float, reserve: float = 60.0, floor: float = 15.0) -> float:
    left = ctx.time_left()
    room = cap if left is None else min(cap, left - reserve)
    return max(floor, room)


def _gone(undo, *codes: str):
    """A cleanup where only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _clear_function_logs(logs, name: str, budget_s: float) -> None:
    """Remove the function's log group until three reads in a row no longer find it."""
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name!r} kept returning for {budget_s:.0f}s")
            time.sleep(2)


def _scorer_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("scorer.py", _SCORER)
    return buf.getvalue()


def _make_scorer(ctx, iam, lam, logs) -> str:
    role = ctx.unique_name("sim2real-xsvc-evalfn-")
    iam.create_role(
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
    )
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    name = ctx.unique_name("sim2real-xsvc-evalfn-")
    ctx.on_cleanup(lambda: _clear_function_logs(logs, f"/aws/lambda/{name}", 120.0))
    stop = time.monotonic() + _wait_budget(ctx, 90.0)
    delay = 1.0
    while True:
        try:
            made = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="scorer.score",
                Code={"ZipFile": _scorer_zip()},
                Timeout=30,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A new execution role is refused until IAM has propagated it.
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            if time.monotonic() > stop:
                raise AssertionError(f"the evaluator's new role never became assumable: {err!r}")
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(
        _gone(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45}
    )
    lam.add_permission(
        FunctionName=name,
        StatementId="agentcore-evaluations",
        Action="lambda:InvokeFunction",
        Principal="bedrock-agentcore.amazonaws.com",
        SourceAccount=ctx.account,
    )
    return made["FunctionArn"]


def _drop_evaluator(ctl, evaluator_id: str, budget_s: float) -> None:
    try:
        ctl.delete_evaluator(evaluatorId=evaluator_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            ctl.get_evaluator(evaluatorId=evaluator_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"evaluator still present {budget_s:.0f}s after its delete")
        time.sleep(2)


def _make_evaluator(ctx, ctl, fn_arn: str, level: str) -> str:
    name = ("sim2real_" + level.lower() + "_" + ctx.unique_name("")).replace("-", "_")[:48]
    made = ctl.create_evaluator(
        evaluatorName=name,
        level=level,
        evaluatorConfig={
            "codeBased": {"lambdaConfig": {"lambdaArn": fn_arn, "lambdaTimeoutInSeconds": 30}}
        },
        tags={"sim2real": CHECK},
    )
    evaluator_id = made["evaluatorId"]
    ctx.on_cleanup(lambda eid=evaluator_id: _drop_evaluator(ctl, eid, 120.0))
    assert _EVALUATOR_ID.fullmatch(evaluator_id), (
        f"CreateEvaluator returned a {level} evaluatorId of {len(evaluator_id)} characters "
        "outside the custom evaluator grammar"
    )
    stop = time.monotonic() + _wait_budget(ctx, 120.0)
    status = made["status"]
    while status != "ACTIVE":
        assert status in ("CREATING", "UPDATING"), (
            f"{level} evaluator settled at {status!r}, expected 'ACTIVE'"
        )
        if time.monotonic() > stop:
            raise AssertionError(f"{level} evaluator still {status!r} at the deadline")
        time.sleep(2)
        status = ctl.get_evaluator(evaluatorId=evaluator_id)["status"]
    return evaluator_id


def _span(trace_id: str, span_id: str, session_id: str, start_ns: int) -> dict:
    return {
        "traceId": trace_id,
        "spanId": span_id,
        "name": "invoke_agent ReferenceProbe",
        "kind": "INTERNAL",
        "startTimeUnixNano": start_ns,
        "endTimeUnixNano": start_ns + 500_000_000,
        "attributes": {"gen_ai.operation.name": "invoke_agent", "session.id": session_id},
        "status": {"code": "OK"},
        "scope": {"name": "strands-agents"},
    }


def _seen(agentcore, evaluator_id: str, **kwargs) -> dict:
    """What the evaluator function reported it received, from the one result Evaluate returns."""
    results = agentcore.evaluate(evaluatorId=evaluator_id, **kwargs)["evaluationResults"]
    assert len(results) == 1, f"expected one evaluation result, got {len(results)}: {results!r}"
    result = results[0]
    assert "errorCode" not in result, (
        f"the code-based evaluation failed: {result.get('errorCode')!r} "
        f"{result.get('errorMessage')!r}"
    )
    assert result.get("label") == "PASS", f"label {result.get('label')!r}, expected 'PASS'"
    return json.loads(result["explanation"])


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A code-based evaluator's Lambda gets session ground truth plus the targeted trace's at TRACE
    level, every reference input at SESSION level, and an empty list when none is given.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    fn_arn = _make_scorer(ctx, iam, lam, logs)
    trace_level = _make_evaluator(ctx, ctl, fn_arn, "TRACE")
    session_level = _make_evaluator(ctx, ctl, fn_arn, "SESSION")

    token = ctx.unique_name("")
    session_id = f"session-{token}"
    first_trace = "1f" * 15 + "0a"
    second_trace = "2e" * 15 + "0b"
    start = int(time.time() * 1_000_000_000)
    spans = {
        "sessionSpans": [
            _span(first_trace, "1f1f1f1f1f1f1f01", session_id, start),
            _span(second_trace, "2e2e2e2e2e2e2e02", session_id, start + 1_000_000_000),
        ]
    }
    session_mark = f"session-truth-{token}"
    first_mark = f"first-truth-{token}"
    second_mark = f"second-truth-{token}"
    references = [
        {"context": {"spanContext": {"sessionId": session_id}},
         "assertions": [{"text": session_mark}]},
        {"context": {"spanContext": {"sessionId": session_id, "traceId": first_trace}},
         "expectedResponse": {"text": first_mark}},
        {"context": {"spanContext": {"sessionId": session_id, "traceId": second_trace}},
         "expectedResponse": {"text": second_mark}},
    ]

    trace_seen = _seen(
        agentcore,
        trace_level,
        evaluationInput=spans,
        evaluationTarget={"traceIds": [first_trace]},
        evaluationReferenceInputs=references,
    )
    assert trace_seen["level"] == "TRACE", f"TRACE evaluator was told {trace_seen['level']!r}"
    assert trace_seen["targetTraces"] == [first_trace], (
        f"TRACE evaluator's target traces were {trace_seen['targetTraces']!r}"
    )
    want_trace = sorted(
        [{"mark": first_mark, "traceId": first_trace}, {"mark": session_mark, "traceId": None}],
        key=lambda r: r["mark"],
    )
    assert trace_seen["refs"] == want_trace, (
        f"TRACE evaluator received reference inputs {trace_seen['refs']!r}, expected the "
        f"session-level one and the targeted trace's only: {want_trace!r}"
    )

    session_seen = _seen(
        agentcore,
        session_level,
        evaluationInput=spans,
        evaluationReferenceInputs=references,
    )
    assert session_seen["level"] == "SESSION", (
        f"SESSION evaluator was told {session_seen['level']!r}"
    )
    want_session = sorted(
        [
            {"mark": session_mark, "traceId": None},
            {"mark": first_mark, "traceId": first_trace},
            {"mark": second_mark, "traceId": second_trace},
        ],
        key=lambda r: r["mark"],
    )
    assert session_seen["refs"] == want_session, (
        f"SESSION evaluator received {session_seen['refs']!r}, expected all three: "
        f"{want_session!r}"
    )

    bare_seen = _seen(
        agentcore,
        trace_level,
        evaluationInput=spans,
        evaluationTarget={"traceIds": [first_trace]},
    )
    assert bare_seen["refs"] == [], (
        f"with no ground truth the evaluator still received reference inputs {bare_seen['refs']!r}"
    )
    assert bare_seen["spanCount"] == 2, (
        f"the evaluator saw {bare_seen['spanCount']} session spans, expected the 2 sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
