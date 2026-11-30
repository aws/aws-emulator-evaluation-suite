"""code-based-evaluator-lambda-error-response-rejected."""
from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-based-evaluator-lambda-error-response-rejected"
GROUP = "evaluations"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"
_SCORER_SOURCE = '''
import hashlib


def handler(event, context):
    spans = (event.get("evaluationInput") or {}).get("sessionSpans") or []
    texts = []
    for span in spans:
        value = (span.get("attributes") or {}).get("gen_ai.completion")
        if isinstance(value, str):
            texts.append(value)
    if not texts:
        return {
            "errorCode": "NO_COMPLETION",
            "errorMessage": "none of %d spans carries a completion" % len(spans),
        }
    digest = hashlib.sha256("".join(texts).encode("utf-8")).hexdigest()[:16]
    level = event.get("evaluationLevel")
    name = event.get("evaluatorName")
    return {"label": "SCORED", "value": float(len(texts)), "explanation": f"{level}:{name}:{digest}"}
'''


def _budget(ctx, want: float, floor: float = 15.0) -> float:
    """``want`` seconds, cut to what the runner has left, never below ``floor``."""
    left = ctx.time_left()
    return want if left is None else max(floor, min(want, left - 30.0))


def _wait_for(read, done, *, budget_s: float, pause_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when ``budget_s`` runs out."""
    end = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause_s)
        value = read()
    return value


def _teardown(undo, *gone_codes: str):
    """A cleanup that treats only ``gone_codes`` as already deleted and raises on anything else."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    end = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=name),
                      "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > end:
                raise AssertionError(f"log group {name} still reappearing after {budget_s:.0f}s")
            time.sleep(2)


def _scorer_function(ctx, iam, awslambda, logs) -> str:
    """Create the scoring function under its own role; return its ARN."""
    role = ctx.unique_name("sim2real-xsvc-evalfn-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("scorer.py", _SCORER_SOURCE)
    fn = ctx.unique_name("sim2real-xsvc-scorer-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    def create():
        try:
            return awslambda.create_function(
                FunctionName=fn, Runtime=_RUNTIME, Role=role_arn, Handler="scorer.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=30, Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            # A fresh role is not yet assumable by Lambda; only that refusal is waited out.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and (
                "assume" in exc.response["Error"]["Message"]
            ):
                return None
            raise

    created = _wait_for(create, lambda r: r is not None, budget_s=_budget(ctx, 90.0),
                        pause_s=2.0, what="CreateFunction accepting the new role")
    ctx.on_cleanup(_teardown(lambda: awslambda.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    state = _wait_for(
        lambda: awslambda.get_function_configuration(FunctionName=fn)["State"],
        lambda s: s in ("Active", "Failed"), budget_s=_budget(ctx, 90.0), pause_s=2.0,
        what=f"function {fn} leaving Pending",
    )
    assert state == "Active", f"scoring function settled at {state!r}, expected 'Active'"
    awslambda.add_permission(
        FunctionName=fn, StatementId="agentcore-evaluations", Action="lambda:InvokeFunction",
        Principal="bedrock-agentcore.amazonaws.com", SourceAccount=ctx.account,
    )
    return created["FunctionArn"]


def _delete_evaluator(control, evaluator_id: str, budget_s: float) -> None:
    """Delete the evaluator and wait until a read no longer finds it."""
    _teardown(lambda: control.delete_evaluator(evaluatorId=evaluator_id),
              "ResourceNotFoundException")()
    end = time.monotonic() + budget_s
    while True:
        try:
            status = control.get_evaluator(evaluatorId=evaluator_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"evaluator still present at {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _span(trace_id: str, span_id: str, session_id: str, completion: str) -> dict:
    start = time.time_ns()
    return {
        "traceId": trace_id,
        "spanId": span_id,
        "name": "invoke_agent ScoringProbe",
        "kind": "INTERNAL",
        "startTimeUnixNano": start,
        "endTimeUnixNano": start + 500_000_000,
        "attributes": {
            "gen_ai.operation.name": "invoke_agent",
            "session.id": session_id,
            "gen_ai.completion": completion,
        },
        "status": {"code": "OK"},
        "scope": {"name": "strands-agents"},
    }


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A code-based evaluator whose Lambda answers with errorCode and errorMessage yields a result
    carrying exactly that error and no label or value; the same evaluator scores a valid session.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    function_arn = _scorer_function(ctx, iam, awslambda, logs)

    name = "refuser_" + ctx.unique_name("").replace("-", "")
    evaluator = control.create_evaluator(
        evaluatorName=name,
        level="SESSION",
        evaluatorConfig={"codeBased": {"lambdaConfig": {"lambdaArn": function_arn}}},
        tags={"sim2real": CHECK},
    )
    evaluator_id = evaluator["evaluatorId"]
    ctx.on_cleanup(lambda: _delete_evaluator(control, evaluator_id, _budget(ctx, 120.0)))
    status = _wait_for(
        lambda: control.get_evaluator(evaluatorId=evaluator_id)["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"), budget_s=_budget(ctx, 120.0), pause_s=2.0,
        what="evaluator leaving CREATING",
    )
    assert status == "ACTIVE", f"evaluator settled at {status!r}, expected 'ACTIVE'"

    # Positive control: a span carrying a completion is scored by the function.
    nonce = ctx.unique_name("completion-")
    trace_id = hashlib.md5(nonce.encode()).hexdigest()
    scored = agentcore.evaluate(
        evaluatorId=evaluator_id,
        evaluationInput={"sessionSpans": [_span(trace_id, trace_id[16:], ctx.unique_name("s-"), nonce)]},
    )["evaluationResults"]
    assert len(scored) == 1 and scored[0].get("label") == "SCORED", (
        f"the control session was not scored by the function: {scored!r}"
    )

    # The one change: the span carries no completion, so the function answers with an error.
    bare = _span(trace_id, trace_id[:16], ctx.unique_name("s-"), nonce)
    del bare["attributes"]["gen_ai.completion"]
    refused = agentcore.evaluate(
        evaluatorId=evaluator_id, evaluationInput={"sessionSpans": [bare]}
    )["evaluationResults"]
    assert len(refused) == 1, f"expected one result for one session, got {refused!r}"
    got = (refused[0].get("errorCode"), refused[0].get("errorMessage"))
    assert got == ("NO_COMPLETION", "none of 1 spans carries a completion"), (
        f"the result carried {got!r}, expected the function's own error "
        "('NO_COMPLETION', 'none of 1 spans carries a completion')"
    )
    assert "label" not in refused[0] and "value" not in refused[0], (
        f"an errored evaluation still carried a score: {refused[0]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
