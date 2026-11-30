"""code-evaluator-lambda-receives-versioned-payload."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-evaluator-lambda-receives-versioned-payload"
GROUP = "server-side"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.12"
# The evaluator reports what it was handed in its own explanation, so the Evaluate caller reads
# the payload the Lambda function received.
_EVALUATOR_SOURCE = '''
import json


def handler(event, context):
    seen = {
        key: event.get(key)
        for key in (
            "schemaVersion", "evaluatorId", "evaluatorName", "evaluationLevel",
            "evaluationInput", "evaluationTarget",
        )
    }
    return {"label": "PASS", "value": 1.0, "explanation": json.dumps(seen, sort_keys=True)}
'''
# The id pattern the CreateEvaluator output declares for a custom evaluator: name, dash, 10 chars.
_EVALUATOR_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Evaluate with a code-based evaluator invokes its Lambda function with schemaVersion "1.0",
    the evaluator's own id, name and level, every field of the caller's spans with its value and
    its trace target, and returns the function's label, value and explanation as its result.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    function_arn = _create_function(ctx, iam, awslambda)
    awslambda.add_permission(
        FunctionName=function_arn,
        StatementId="evaluations-invoke",
        Action="lambda:InvokeFunction",
        Principal="bedrock-agentcore.amazonaws.com",
        SourceAccount=ctx.account,
    )

    evaluator_name = ("codeeval_" + ctx.unique_name("").replace("-", "_"))[:48]
    created = control.create_evaluator(
        evaluatorName=evaluator_name,
        level="TRACE",
        evaluatorConfig={
            "codeBased": {"lambdaConfig": {"lambdaArn": function_arn, "lambdaTimeoutInSeconds": 30}}
        },
        tags={"sim2real": CHECK},
    )
    evaluator_id = created["evaluatorId"]
    ctx.on_cleanup(lambda eid=evaluator_id: _delete_evaluator(ctx, control, eid))
    assert len(evaluator_id) <= 111 and _EVALUATOR_ID.fullmatch(evaluator_id), (
        f"CreateEvaluator returned evaluatorId {evaluator_id!r}, expected the "
        "name-dash-10-character form of at most 111 characters"
    )
    status = _poll(
        lambda: control.get_evaluator(evaluatorId=evaluator_id)["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"),
        ctx,
        what=f"evaluator {evaluator_id} settled",
    )
    assert status == "ACTIVE", f"evaluator settled at {status!r}, expected 'ACTIVE'"

    trace_id = "5c1e0a7f3b9d4e21a6f80c2d4b7e9a13"
    span_id = "7e3a91c05d2b4f68"
    session_id = ctx.unique_name("sess-")
    start_ns = 1_700_000_000_000_000_000
    spans = [
        {
            "traceId": trace_id,
            "spanId": span_id,
            "name": "invoke_agent ledger_agent",
            "kind": "INTERNAL",
            "startTimeUnixNano": start_ns,
            "endTimeUnixNano": start_ns + 2_000_000_000,
            "attributes": {"gen_ai.operation.name": "invoke_agent", "session.id": session_id},
            "status": {"code": "OK"},
            "scope": {"name": "strands-agents"},
        }
    ]
    response = agentcore.evaluate(
        evaluatorId=evaluator_id,
        evaluationInput={"sessionSpans": spans},
        evaluationTarget={"traceIds": [trace_id]},
    )
    results = response["evaluationResults"]
    assert len(results) == 1, f"expected one evaluation result for one trace, got {results!r}"
    result = results[0]
    assert "errorCode" not in result, (
        f"the evaluation reported an error instead of the function's result: "
        f"{result.get('errorCode')!r} {result.get('errorMessage')!r}"
    )
    assert result["evaluatorId"] == evaluator_id, (
        f"result names evaluator {result['evaluatorId']!r}, expected the one created"
    )
    assert result.get("label") == "PASS" and result.get("value") == 1.0, (
        f"result label/value {result.get('label')!r}/{result.get('value')!r}, expected the "
        "function's 'PASS'/1.0"
    )
    seen = json.loads(result["explanation"])
    expected = {
        "schemaVersion": "1.0",
        "evaluatorId": evaluator_id,
        "evaluatorName": evaluator_name,
        "evaluationLevel": "TRACE",
    }
    for key, want in expected.items():
        got = seen.get(key)
        assert got == want, f"the evaluator function received {key}={got!r}, expected {want!r}"
    received = (seen.get("evaluationInput") or {}).get("sessionSpans")
    assert isinstance(received, list) and len(received) == len(spans), (
        f"the evaluator function received evaluationInput {seen.get('evaluationInput')!r}, "
        f"expected sessionSpans holding the {len(spans)} span(s) sent"
    )
    for sent, got in zip(spans, received):
        missing = _missing(sent, got)
        assert not missing, (
            f"span {sent['spanId']!r} reached the evaluator function without the sent "
            f"field(s) {missing!r}; received {got!r}"
        )
    target = seen.get("evaluationTarget")
    assert isinstance(target, dict) and target.get("traceIds") == [trace_id], (
        f"the evaluator function received evaluationTarget={target!r}, expected traceIds "
        f"{[trace_id]!r}"
    )
    # A trace-level target carries span ids only for tool-level evaluation, so any other key
    # present is spanIds, left empty.
    extra = {k: v for k, v in target.items() if k != "traceIds"}
    assert set(extra) <= {"spanIds"} and not extra.get("spanIds"), (
        f"the trace-level evaluationTarget also carried {extra!r}, expected at most an empty "
        "spanIds"
    )


def _missing(sent, got, path=""):
    """Paths of the sent fields that ``got`` lacks or holds with a different value."""
    if not isinstance(sent, dict):
        return [] if sent == got else [path or "<value>"]
    if not isinstance(got, dict):
        return [path or "<object>"]
    out = []
    for key, value in sent.items():
        where = f"{path}.{key}" if path else key
        out += _missing(value, got[key], where) if key in got else [where]
    return out


def _create_function(ctx, iam, awslambda) -> str:
    """A function whose role trusts Lambda and grants nothing else."""
    role_name = ctx.unique_name("sim2real-xsvc-eval-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("evaluator.py", _EVALUATOR_SOURCE)
    name = ctx.unique_name("sim2real-xsvc-eval-")[:64]

    def attempt():
        try:
            return awslambda.create_function(
                FunctionName=name,
                Runtime=_RUNTIME,
                Role=role_arn,
                Handler="evaluator.handler",
                Code={"ZipFile": archive.getvalue()},
                Timeout=20,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            # A just-created role may not be assumable yet; only that refusal is retried.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and (
                "cannot be assumed" in exc.response["Error"]["Message"]
            ):
                return None
            raise

    arn = _poll(attempt, lambda r: r is not None, ctx, what="CreateFunction accepted the new role")
    ctx.on_cleanup(
        _teardown(lambda: awslambda.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    state = _poll(
        lambda: awslambda.get_function_configuration(FunctionName=name)["State"],
        lambda s: s in ("Active", "Failed"),
        ctx,
        what=f"function {name} active",
    )
    assert state == "Active", f"function settled at {state!r}, expected 'Active'"
    return arn


def _delete_evaluator(ctx, control, evaluator_id):
    """Delete the evaluator and wait, within the cleanup budget, until a read no longer finds it."""
    try:
        control.delete_evaluator(evaluatorId=evaluator_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    budget = max(10.0, (ctx.time_left() or 50.0) - 5.0)
    deadline = time.monotonic() + budget
    while time.monotonic() < deadline:
        try:
            control.get_evaluator(evaluatorId=evaluator_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"evaluator {evaluator_id} still readable {budget:.0f} s after its delete")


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


def _poll(probe, done, ctx, *, what, floor_s=5.0, cap_s=180.0, interval_s=2.0):
    """Read until ``done`` holds, within the check's remaining time; raise on timeout."""
    budget = max(floor_s, min(cap_s, (ctx.time_left() or cap_s) - 60.0))
    deadline = time.monotonic() + budget
    last = probe()
    while not done(last):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached within {budget:.0f} s; last {last!r}")
        time.sleep(interval_s)
        last = probe()
    return last


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
