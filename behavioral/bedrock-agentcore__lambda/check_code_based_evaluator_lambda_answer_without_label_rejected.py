"""code-based-evaluator-lambda-answer-without-label-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-based-evaluator-lambda-answer-without-label-rejected"
GROUP = "evaluations"
SERVICES = ["bedrock-agentcore", "lambda"]

# A success answer must carry a label; this one returns only a value and an explanation.
_UNLABELLED = '''
def handler(event, context):
    return {"value": 0.75, "explanation": "unlabelled " + event["evaluatorName"]}
'''

# The legal neighbour: the same answer with its label.
_LABELLED = '''
def handler(event, context):
    return {"label": "OK", "value": 0.75, "explanation": "labelled " + event["evaluatorName"]}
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
    """A function whose execution role grants nothing: it only computes and returns."""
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
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx):
    """A code-based evaluator whose Lambda answers without the required label yields an error
    result with no score; the same evaluator scores once the function returns a label.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]

    fn_arn, fn_name = _function(ctx, iam, lam, _UNLABELLED)
    lam.add_permission(
        FunctionName=fn_name, StatementId="agentcore-evaluations",
        Action="lambda:InvokeFunction", Principal="bedrock-agentcore.amazonaws.com",
        SourceAccount=account,
    )
    evaluator_name = ctx.unique_name("sim2real_xsvc_nolabel_").replace("-", "_")[:48]
    evaluator_id = control.create_evaluator(
        evaluatorName=evaluator_name, level="SESSION",
        evaluatorConfig={"codeBased": {"lambdaConfig": {"lambdaArn": fn_arn,
                                                        "lambdaTimeoutInSeconds": 30}}},
        tags={"sim2real": CHECK},
    )["evaluatorId"]
    ctx.on_cleanup(_teardown(lambda: control.delete_evaluator(evaluatorId=evaluator_id),
                             "ResourceNotFoundException"))
    status = _wait(ctx, lambda: control.get_evaluator(evaluatorId=evaluator_id)["status"],
                   lambda s: s in ("ACTIVE", "CREATE_FAILED"), budget_s=120,
                   what="evaluator active")
    assert status == "ACTIVE", f"evaluator settled at {status!r}, expected 'ACTIVE'"

    spans = _spans(ctx.unique_name("t").replace("-", "")[-10:])
    refused = agentcore.evaluate(
        evaluatorId=evaluator_id, evaluationInput={"sessionSpans": spans},
    )["evaluationResults"]
    assert len(refused) == 1, f"expected one session-level result, got {refused!r}"
    got = (refused[0].get("errorCode"), refused[0].get("errorMessage"))
    want = (
        "InvalidLambdaResponse",
        "Invalid Lambda response: 'LambdaEvaluationErrorResponse.errorCode': Field required, "
        "'LambdaEvaluationErrorResponse.errorMessage': Field required, "
        "'LambdaEvaluationSuccessResponse.label': Field required",
    )
    assert got == want, f"unlabelled answer gave {got!r}, expected {want!r}"
    for field in ("label", "value", "explanation"):
        assert field not in refused[0], (
            f"the refused answer still reported {field}={refused[0][field]!r}"
        )

    lam.update_function_code(FunctionName=fn_name, ZipFile=_zip(_LABELLED))
    update = _wait(
        ctx, lambda: lam.get_function_configuration(FunctionName=fn_name)["LastUpdateStatus"],
        lambda s: s in ("Successful", "Failed"), budget_s=90, what="code update applied",
    )
    assert update == "Successful", f"code update settled at {update!r}, expected 'Successful'"
    scored = agentcore.evaluate(
        evaluatorId=evaluator_id, evaluationInput={"sessionSpans": spans},
    )["evaluationResults"]
    assert len(scored) == 1 and "errorCode" not in scored[0], (
        f"the labelled answer was not scored: {scored!r}"
    )
    assert (scored[0].get("label"), scored[0].get("value"), scored[0].get("explanation")) == (
        "OK", 0.75, f"labelled {evaluator_name}"
    ), f"labelled answer mapped to {scored[0]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
