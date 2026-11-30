"""code-based-evaluator-lambda-receives-session-spans-and-target."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-based-evaluator-lambda-receives-session-spans-and-target"
GROUP = "evaluations"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"

# The evaluator scores PASS and explains with a digest of exactly what its input event held.
_EVALUATOR_SOURCE = '''
import json


def handler(event, context):
    spans = (event.get("evaluationInput") or {}).get("sessionSpans") or []
    digest = {
        "schemaVersion": event.get("schemaVersion"),
        "evaluatorId": event.get("evaluatorId"),
        "evaluatorName": event.get("evaluatorName"),
        "level": event.get("evaluationLevel"),
        "target": event.get("evaluationTarget"),
        "spanIds": sorted(s.get("spanId") for s in spans if isinstance(s, dict)),
        "markers": sorted(
            str((s.get("attributes") or {}).get("check.marker"))
            for s in spans if isinstance(s, dict)
        ),
    }
    return {"label": "PASS", "value": 1.0, "explanation": json.dumps(digest, sort_keys=True)}
'''


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Evaluate with a code-based evaluator invokes its Lambda with the caller's session spans; a
    TRACE evaluator's input names the targeted trace and a SESSION evaluator's input names none.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]
    stem = ctx.unique_name("sim2real-xsvc-ceval-")

    role_arn = _make_role(ctx, iam, f"{stem}-fn", account)
    function_arn = _make_function(ctx, awslambda, f"{stem}-fn", role_arn)

    tag = stem.rsplit("-", 1)[-1]
    trace_ev = _make_evaluator(ctx, control, f"traceEval_{tag}", "TRACE", function_arn)
    session_ev = _make_evaluator(ctx, control, f"sessionEval_{tag}", "SESSION", function_arn)

    session_id = f"session-{uuid.uuid4().hex}"
    trace_a, trace_b = uuid.uuid4().hex, uuid.uuid4().hex
    spans = [_span(trace_a, session_id), _span(trace_b, session_id)]
    span_ids = sorted(s["spanId"] for s in spans)
    markers = sorted(s["attributes"]["check.marker"] for s in spans)

    traced = agentcore.evaluate(
        evaluatorId=trace_ev,
        evaluationInput={"sessionSpans": spans},
        evaluationTarget={"traceIds": [trace_a]},
    )["evaluationResults"]
    assert len(traced) == 1, f"a one-trace target gave {len(traced)} results: {traced!r}"
    seen = _digest(traced[0])
    assert seen["level"] == "TRACE" and seen["evaluatorId"] == trace_ev, (
        f"the TRACE evaluator's Lambda saw level {seen['level']!r} and evaluator "
        f"{seen['evaluatorId']!r}"
    )
    assert seen["spanIds"] == span_ids and seen["markers"] == markers, (
        f"the Lambda received spans {seen['spanIds']!r} with markers {seen['markers']!r}, "
        f"expected the caller's {span_ids!r} and {markers!r}"
    )
    assert (seen["target"] or {}).get("traceIds") == [trace_a], (
        f"the TRACE evaluator's Lambda saw evaluationTarget {seen['target']!r}, expected "
        f"traceIds of the one targeted trace"
    )
    assert seen["schemaVersion"] == "1.0", f"schemaVersion was {seen['schemaVersion']!r}"
    assert traced[0].get("label") == "PASS" and traced[0].get("value") == 1.0, (
        f"the Lambda's label and value did not come back as the result: {traced[0]!r}"
    )

    sessioned = agentcore.evaluate(
        evaluatorId=session_ev, evaluationInput={"sessionSpans": spans},
    )["evaluationResults"]
    assert len(sessioned) == 1, f"a session evaluation gave {len(sessioned)} results: {sessioned!r}"
    whole = _digest(sessioned[0])
    assert whole["level"] == "SESSION" and whole["evaluatorId"] == session_ev, (
        f"the SESSION evaluator's Lambda saw level {whole['level']!r} and evaluator "
        f"{whole['evaluatorId']!r}"
    )
    assert whole["spanIds"] == span_ids and whole["markers"] == markers, (
        f"the SESSION evaluator's Lambda received spans {whole['spanIds']!r}, expected {span_ids!r}"
    )
    assert whole["target"] is None, (
        f"a SESSION evaluator's Lambda received evaluationTarget {whole['target']!r}, expected none"
    )


def _digest(result):
    assert "errorCode" not in result, (
        f"Evaluate reported {result.get('errorCode')!r}: {result.get('errorMessage')!r}"
    )
    explanation = result.get("explanation")
    assert explanation, f"the result carries no explanation from the Lambda: {result!r}"
    return json.loads(explanation)


def _span(trace_id, session_id):
    span_id = uuid.uuid4().hex[:16]
    return {
        "traceId": trace_id,
        "spanId": span_id,
        "name": "invoke_agent check_agent",
        "kind": "INTERNAL",
        "startTimeUnixNano": 1700000000000000000,
        "endTimeUnixNano": 1700000002000000000,
        "durationNano": 2000000000,
        "attributes": {
            "session.id": session_id,
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "check_agent",
            "check.marker": f"m-{span_id}",
        },
        "status": {"code": "OK"},
    }


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _make_role(ctx, iam, name, account):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": account}},
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _make_function(ctx, awslambda, name, role_arn):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _EVALUATOR_SOURCE)
    created = None
    for attempt in range(10):
        try:
            created = awslambda.create_function(
                FunctionName=name, Runtime=_RUNTIME, Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role minted moments ago may not be assumable by Lambda yet.
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            assert attempt < 9 and _budget(ctx, 120.0) > 10, f"role never assumable: {err!r}"
            time.sleep(min(2 * 2 ** attempt, 10))
    ctx.on_cleanup(_teardown(
        lambda: awslambda.delete_function(FunctionName=name), "ResourceNotFoundException"
    ))
    awslambda.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return created["FunctionArn"]


def _make_evaluator(ctx, control, name, level, function_arn):
    evaluator_id = control.create_evaluator(
        evaluatorName=name,
        level=level,
        evaluatorConfig={"codeBased": {"lambdaConfig": {"lambdaArn": function_arn,
                                                        "lambdaTimeoutInSeconds": 30}}},
        tags={"sim2real": CHECK},
    )["evaluatorId"]
    ctx.on_cleanup(lambda eid=evaluator_id: _delete_evaluator(control, eid))
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        got = control.get_evaluator(evaluatorId=evaluator_id)
        if got["status"] == "ACTIVE":
            return evaluator_id
        assert got["status"] not in ("CREATE_FAILED", "UPDATE_FAILED"), (
            f"evaluator {name} settled at {got['status']!r}"
        )
        assert time.monotonic() < deadline, f"evaluator {name} still {got['status']!r}"
        time.sleep(2)


def _delete_evaluator(control, evaluator_id, budget_s: float = 120.0):
    try:
        control.delete_evaluator(evaluatorId=evaluator_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = control.get_evaluator(evaluatorId=evaluator_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"teardown: evaluator still {status!r} after {budget_s}s")
        time.sleep(2)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
