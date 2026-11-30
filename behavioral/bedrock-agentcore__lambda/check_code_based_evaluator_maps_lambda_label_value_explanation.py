"""code-based-evaluator-maps-lambda-label-value-explanation."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-based-evaluator-maps-lambda-label-value-explanation"
GROUP = "evaluations"
SERVICES = ["bedrock-agentcore", "lambda"]

# The scorer reads only what AgentCore hands it, so every field of its answer is a function of
# the delivered payload: a result that did not come from this invocation cannot match.
_SCORER = '''
def handler(event, context):
    spans = event["evaluationInput"]["sessionSpans"]
    names = sorted(s["name"] for s in spans)
    parts = [event["schemaVersion"], event["evaluatorName"], event["evaluationLevel"]] + names
    return {"label": "SCORED", "value": 0.25 * len(spans), "explanation": "|".join(parts)}
'''


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, probe, done, *, budget_s, what):
    """Poll ``probe`` until ``done`` holds, within the check's remaining time; raise on timeout."""
    left = ctx.time_left()
    budget_s = max(15.0, min(budget_s, (left if left is not None else budget_s) - 60))
    deadline = time.monotonic() + budget_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last {last!r}")
        time.sleep(2)


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("scorer.py", source)
    return buf.getvalue()


def _function(ctx, iam, lam, source):
    """A function with an execution role that grants nothing, so it can only compute and return."""
    role = ctx.unique_name("sim2real-xsvc-evfn-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-xsvc-scorer-")[:64]
    deadline = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 300) - 200))
    for attempt in range(10):
        try:
            fn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="scorer.handler", Code={"ZipFile": _zip(source)}, Timeout=30,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda; nothing else is retried.
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or time.monotonic() > deadline or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    state = _wait(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
                  lambda s: s in ("Active", "Failed"), budget_s=90, what="function active")
    assert state == "Active", f"scorer function settled at {state!r}, expected 'Active'"
    return fn["FunctionArn"], name


def _spans(token):
    """Two minimal OTel spans of one session, named with this run's token."""
    session = f"session-{token}"
    trace = "5e1f0c2d3b4a59687766554433221100"
    start = int(time.time() * 1_000_000_000)
    out = []
    for i, label in enumerate(("plan", "answer")):
        out.append({
            "traceId": trace,
            "spanId": f"5e1f0c2d3b4a59{i:02d}",
            "name": f"invoke_agent {label}-{token}",
            "kind": "INTERNAL",
            "startTimeUnixNano": start + i * 1_000_000,
            "endTimeUnixNano": start + i * 1_000_000 + 500_000_000,
            "attributes": {"gen_ai.operation.name": "invoke_agent", "session.id": session},
            "status": {"code": "OK"},
            "scope": {"name": "strands-agents"},
        })
    return out


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx):
    """Evaluate with a code-based evaluator invokes its Lambda with the session spans and returns
    the function's label, value and explanation as the evaluation result.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]

    fn_arn, fn_name = _function(ctx, iam, lam, _SCORER)
    lam.add_permission(
        FunctionName=fn_name, StatementId="agentcore-evaluations",
        Action="lambda:InvokeFunction", Principal="bedrock-agentcore.amazonaws.com",
        SourceAccount=account,
    )

    evaluator_name = ctx.unique_name("sim2real_xsvc_ev_").replace("-", "_")[:48]
    created = control.create_evaluator(
        evaluatorName=evaluator_name, level="SESSION",
        evaluatorConfig={"codeBased": {"lambdaConfig": {"lambdaArn": fn_arn,
                                                        "lambdaTimeoutInSeconds": 30}}},
        tags={"sim2real": CHECK},
    )
    evaluator_id = created["evaluatorId"]
    ctx.on_cleanup(_teardown(lambda: control.delete_evaluator(evaluatorId=evaluator_id),
                             "ResourceNotFoundException"))
    status = _wait(ctx, lambda: control.get_evaluator(evaluatorId=evaluator_id)["status"],
                   lambda s: s in ("ACTIVE", "CREATE_FAILED"), budget_s=120,
                   what="evaluator active")
    assert status == "ACTIVE", f"evaluator settled at {status!r}, expected 'ACTIVE'"

    token = ctx.unique_name("t").replace("-", "")[-10:]
    spans = _spans(token)
    results = agentcore.evaluate(
        evaluatorId=evaluator_id, evaluationInput={"sessionSpans": spans},
    )["evaluationResults"]
    assert len(results) == 1, f"expected one session-level result, got {results!r}"
    result = results[0]
    assert "errorCode" not in result, (
        f"the evaluator's answer was reported as an error: {result.get('errorCode')!r} "
        f"{result.get('errorMessage')!r}"
    )
    names = sorted(s["name"] for s in spans)
    expected = "|".join(["1.0", evaluator_name, "SESSION"] + names)
    assert result.get("explanation") == expected, (
        f"explanation {result.get('explanation')!r}, expected the evaluator's echo {expected!r}"
    )
    assert result.get("label") == "SCORED", f"label {result.get('label')!r}, expected 'SCORED'"
    assert result.get("value") == 0.5, f"value {result.get('value')!r}, expected 0.5 for 2 spans"
    assert result.get("evaluatorId") == evaluator_id, (
        f"result names evaluator {result.get('evaluatorId')!r}, expected the one created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
