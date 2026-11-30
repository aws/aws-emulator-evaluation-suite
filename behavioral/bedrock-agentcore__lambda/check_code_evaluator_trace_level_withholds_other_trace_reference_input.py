"""code-evaluator-trace-level-withholds-other-trace-reference-input."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-evaluator-trace-level-withholds-other-trace-reference-input"
GROUP = "evaluators"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"

# The evaluator reports, as its explanation, the level, target and reference inputs it was given.
_EVALUATOR_CODE = """
import json


def handler(event, context):
    seen = {
        "level": event.get("evaluationLevel"),
        "target": event.get("evaluationTarget"),
        "refs": event.get("evaluationReferenceInputs"),
        "spans": len((event.get("evaluationInput") or {}).get("sessionSpans") or []),
    }
    return {"label": "PASS", "value": 1.0, "explanation": json.dumps(seen)[:2000]}
"""


@tags(
    "axis:negative-delivery",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A TRACE-level code-based evaluator's Lambda gets the session's reference inputs and the target
    trace's, never one scoped to another trace in the same session.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]

    exec_role = _make_role(ctx, iam)
    fn_name = ctx.unique_name("sim2real-xsvc-eval-")
    fn_arn = _make_function(ctx, awslambda, logs, exec_role, _EVALUATOR_CODE, fn_name)

    created = control.create_evaluator(
        evaluatorName=ctx.unique_name("sim2real_xsvc_eval_"),
        level="TRACE",
        evaluatorConfig={"codeBased": {"lambdaConfig": {"lambdaArn": fn_arn, "lambdaTimeoutInSeconds": 30}}},
        tags={"sim2real": CHECK},
    )
    evaluator_id = created["evaluatorId"]
    ctx.on_cleanup(lambda eid=evaluator_id: _drop_evaluator(control, eid))
    awslambda.add_permission(
        FunctionName=fn_name,
        StatementId="agentcore-evaluate",
        Action="lambda:InvokeFunction",
        Principal="bedrock-agentcore.amazonaws.com",
        SourceAccount=account,
        SourceArn=created["evaluatorArn"],
    )
    _await_active(ctx, control, evaluator_id)

    session_id = ctx.unique_name("session-")
    trace_a = "0af7651916cd43dd8448eb211c80319c"
    trace_b = "4bf92f3577b34da6a3ce929d0e0e4736"
    start = int(time.time() * 1e9)
    spans = [
        {
            "traceId": trace,
            "spanId": span,
            "name": "invoke_agent probe",
            "kind": "INTERNAL",
            "startTimeUnixNano": start,
            "endTimeUnixNano": start + 1_000_000_000,
            "attributes": {"gen_ai.operation.name": "invoke_agent", "session.id": session_id},
            "status": {"code": "OK"},
            "scope": {"name": "strands-agents"},
        }
        for trace, span in ((trace_a, "b7ad6b7169203331"), (trace_b, "00f067aa0ba902b7"))
    ]
    references = [
        {"context": {"spanContext": {"sessionId": session_id}}, "assertions": [{"text": "s-" + session_id}]},
        {"context": {"spanContext": {"sessionId": session_id, "traceId": trace_a}}, "expectedResponse": {"text": "a-" + session_id}},
        {"context": {"spanContext": {"sessionId": session_id, "traceId": trace_b}}, "expectedResponse": {"text": "b-" + session_id}},
    ]
    out = agentcore.evaluate(
        evaluatorId=evaluator_id,
        evaluationInput={"sessionSpans": spans},
        evaluationReferenceInputs=references,
        evaluationTarget={"traceIds": [trace_a]},
    )
    results = out["evaluationResults"]
    assert len(results) == 1, f"one targeted trace produced {len(results)} results: {results!r}"
    result = results[0]
    assert "errorCode" not in result, f"the evaluation reported an error: {result!r}"
    assert (result.get("label"), result.get("value")) == ("PASS", 1.0), (
        f"the result does not carry the Lambda's own label and value: {result!r}"
    )
    assert result["context"]["spanContext"].get("traceId") == trace_a, (
        f"the result is scoped to {result['context']!r}, not the targeted trace"
    )
    seen = json.loads(result["explanation"])
    assert seen["level"] == "TRACE" and (seen["target"] or {}).get("traceIds") == [trace_a], (
        f"the Lambda was given level {seen['level']!r} and target {seen['target']!r}; expected "
        "TRACE and the one targeted trace"
    )
    # The other trace's reference input is withheld; the session's and the target's arrive.
    def _key(ref):
        return json.dumps(ref, sort_keys=True)

    ordered = sorted(seen["refs"] or [], key=_key)
    assert ordered == sorted(references[:2], key=_key), (
        f"the Lambda received reference inputs {seen['refs']!r}; expected only the session-level "
        f"one and the targeted trace's, without {references[2]!r}"
    )


def _budget(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else min(cap_s, max(20.0, left - 90.0))


def _await_active(ctx, control, evaluator_id):
    deadline = time.monotonic() + _budget(ctx, 180.0)
    while True:
        got = control.get_evaluator(evaluatorId=evaluator_id)
        if got["status"] == "ACTIVE":
            return
        assert got["status"] == "CREATING", f"evaluator settled at {got['status']!r}: {got!r}"
        assert time.monotonic() < deadline, "evaluator still CREATING at the deadline"
        time.sleep(2)


def _drop_evaluator(control, evaluator_id):
    try:
        control.delete_evaluator(evaluatorId=evaluator_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 120.0
    while True:
        try:
            control.get_evaluator(evaluatorId=evaluator_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("teardown: evaluator still present after 120s")
        time.sleep(2)


def _make_role(ctx, iam):
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [trust]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _make_function(ctx, awslambda, logs, role_arn, code, name):
    """Create a function from inline source, retrying only while its new role is not assumable."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", code)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    deadline = time.monotonic() + _budget(ctx, 90.0)
    for attempt in range(10):
        try:
            arn = awslambda.create_function(
                FunctionName=name,
                Runtime=_RUNTIME,
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": buf.getvalue()},
                Timeout=15,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err.get("Message", ""):
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _teardown(lambda: awslambda.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    awslambda.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete the log group until several consecutive reads find it absent."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
