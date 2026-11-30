"""session-code-evaluator-payload-carries-no-evaluation-target."""
from __future__ import annotations

import io
import json
import re
import secrets
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-code-evaluator-payload-carries-no-evaluation-target"
GROUP = "code-based-evaluator"
SERVICES = ["bedrock-agentcore", "lambda"]

# The scorer reports the level and target it was handed, so the result shows what Lambda received.
_SCORER_SOURCE = """
import json


def score(event, context):
    spans = (event.get("evaluationInput") or {}).get("sessionSpans") or []
    seen = {
        "level": event.get("evaluationLevel"),
        "target": event.get("evaluationTarget"),
        "spanCount": len(spans),
    }
    return {"label": "OBSERVED", "value": 1.0, "explanation": json.dumps(seen, sort_keys=True)}
"""


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _clear_logs(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until it stays absent for three reads; raise past the budget."""
    deadline = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept returning for {budget_s}s")
            time.sleep(2)


def _until(ctx, read, ok, what: str, cap_s: float):
    """Re-read until ``ok`` holds, within the time the check has left."""
    deadline = time.monotonic() + max(10.0, min(cap_s, _time_left(ctx) - 60.0))
    last = read()
    while not ok(last):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last read {last!r}")
        time.sleep(2)
        last = read()
    return last


def _drop_evaluator(ctl, evaluator_id: str, budget_s: float = 180.0) -> None:
    try:
        ctl.delete_evaluator(evaluatorId=evaluator_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = ctl.get_evaluator(evaluatorId=evaluator_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluator still {status!r} {budget_s}s after its delete")
        time.sleep(2)


def _span(trace_id: str, span_id: str, session_id: str) -> dict:
    return {
        "traceId": trace_id,
        "spanId": span_id,
        "name": "support_agent.workflow",
        "kind": "INTERNAL",
        "scope": {"name": "opentelemetry.instrumentation.langchain", "version": "0.60.0"},
        "startTimeUnixNano": 1750000000000000000,
        "endTimeUnixNano": 1750000002000000000,
        "durationNano": 2000000000,
        "attributes": {
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "support_agent",
            "session.id": session_id,
        },
        "status": {"code": "OK"},
    }


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A SESSION-level code-based evaluator's Lambda payload has no evaluationTarget, while the same
    function registered at TRACE level receives the targeted trace ids.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    rt = ctx.client("bedrock-agentcore")

    role = ctx.unique_name("sim2real-xsvc-evfn-")[:64]
    fn = ctx.unique_name("sim2real-xsvc-evscore-")[:64]
    stamp = secrets.token_hex(5)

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
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as zf:
        zf.writestr("scorer.py", _SCORER_SOURCE)
    ctx.on_cleanup(lambda: _clear_logs(logs, f"/aws/lambda/{fn}"))

    def _create():
        try:
            return lam.create_function(
                FunctionName=fn,
                Runtime="python3.13",
                Role=role_arn,
                Handler="scorer.score",
                Code={"ZipFile": packed.getvalue()},
                Timeout=20,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidParameterValueException" and "assume" in err["Message"]:
                return None
            raise

    fn_arn = _until(ctx, _create, lambda a: a is not None, "the role never became assumable", 90)
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    lam.add_permission(
        FunctionName=fn,
        StatementId="agentcore-evaluations",
        Action="lambda:InvokeFunction",
        Principal="bedrock-agentcore.amazonaws.com",
        SourceAccount=ctx.account,
    )

    evaluators = {}
    for level in ("SESSION", "TRACE"):
        made = ctl.create_evaluator(
            evaluatorName=f"sim2real_{level.lower()}_{stamp}",
            level=level,
            evaluatorConfig={
                "codeBased": {"lambdaConfig": {"lambdaArn": fn_arn, "lambdaTimeoutInSeconds": 30}}
            },
            tags={"sim2real": CHECK},
        )
        evaluator_id = made["evaluatorId"]
        ctx.on_cleanup(lambda e=evaluator_id: _drop_evaluator(ctl, e))
        assert re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}", evaluator_id), (
            f"the {level} evaluatorId of length {len(evaluator_id)} is off its documented pattern"
        )
        status = _until(
            ctx,
            lambda e=evaluator_id: ctl.get_evaluator(evaluatorId=e)["status"],
            lambda s: s not in ("CREATING", "UPDATING"),
            f"the {level} evaluator never left CREATING",
            180,
        )
        assert status == "ACTIVE", f"the {level} evaluator settled at {status!r}"
        evaluators[level] = evaluator_id

    trace_id = secrets.token_hex(16)
    spans = [_span(trace_id, secrets.token_hex(8), f"session-{stamp}")]

    def _observed(evaluator_id: str, **target) -> dict:
        out = rt.evaluate(
            evaluatorId=evaluator_id, evaluationInput={"sessionSpans": spans}, **target
        )["evaluationResults"]
        assert len(out) == 1, f"Evaluate returned {len(out)} results: {out!r}"
        result = out[0]
        assert "errorCode" not in result, f"the evaluation failed: {result!r}"
        assert result.get("label") == "OBSERVED", (
            f"the result's label {result.get('label')!r} is not the one the function returned"
        )
        return json.loads(result["explanation"])

    # Control: at TRACE level the function is told which trace to score.
    traced = _observed(evaluators["TRACE"], evaluationTarget={"traceIds": [trace_id]})
    assert traced["level"] == "TRACE", f"the TRACE evaluator's payload said {traced!r}"
    assert (traced["target"] or {}).get("traceIds") == [trace_id], (
        f"the TRACE evaluator's payload carried target {traced['target']!r}, "
        f"expected traceIds [{trace_id!r}]"
    )

    session = _observed(evaluators["SESSION"])
    assert session["level"] == "SESSION", f"the SESSION evaluator's payload said {session!r}"
    assert session["spanCount"] == len(spans), (
        f"the SESSION evaluator saw {session['spanCount']} spans, expected {len(spans)}"
    )
    assert session["target"] is None, (
        f"the SESSION evaluator's payload carried evaluationTarget {session['target']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
