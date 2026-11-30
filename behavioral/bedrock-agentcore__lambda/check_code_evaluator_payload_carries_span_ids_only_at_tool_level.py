"""code-evaluator-payload-carries-span-ids-only-at-tool-level."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-evaluator-payload-carries-span-ids-only-at-tool-level"
GROUP = "code-based-evaluator"
SERVICES = ["bedrock-agentcore", "lambda"]

# The evaluator reports, as its explanation, the parts of the payload it was given.
_SOURCE = '''
import json


def score(event, context):
    target = event.get("evaluationTarget")
    report = {
        "schemaVersion": event.get("schemaVersion"),
        "evaluationLevel": event.get("evaluationLevel"),
        "evaluatorName": event.get("evaluatorName"),
        "targetKeys": sorted(target) if isinstance(target, dict) else None,
        "traceIds": (target or {}).get("traceIds"),
        "spanIds": (target or {}).get("spanIds"),
        "spanCount": len((event.get("evaluationInput") or {}).get("sessionSpans") or []),
    }
    has_spans = isinstance(target, dict) and "spanIds" in target
    return {
        "label": "SPANS" if has_spans else "NO_SPANS",
        "value": 1.0 if has_spans else 0.0,
        "explanation": json.dumps(report, sort_keys=True),
    }
'''


def _teardown(undo, *not_found):
    """Run ``undo``; only the named not-found codes mean the resource is already gone."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _left(ctx):
    left = ctx.time_left()
    return 600.0 if left is None else left


def _wait_for(ctx, read, done, *, what, cap_s, every_s=2.0):
    """Poll ``read`` until ``done`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + max(10.0, min(cap_s, _left(ctx) - 60.0))
    value = read()
    while not done(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached; last value {value!r}")
        time.sleep(every_s)
        value = read()
    return value


def _reap_log_group(logs, name, *, budget_s=120.0):
    """Delete ``name`` until three consecutive reads find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(2)


def _drop_evaluator(ctx, control, evaluator_id):
    """Delete the evaluator once it is out of CREATING, then wait until it is not found."""
    deadline = time.monotonic() + max(30.0, min(240.0, _left(ctx) - 10.0))
    sent = False
    while True:
        try:
            status = control.get_evaluator(evaluatorId=evaluator_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in ("CREATING", "UPDATING", "DELETING"):
            try:
                control.delete_evaluator(evaluatorId=evaluator_id)
                sent = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"evaluator still present (status {status!r})")
        time.sleep(2)


def _function(ctx, iam, awslambda, logs, account):
    role = ctx.unique_name("sim2real-xsvc-evalfn-")[:64]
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
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("scorer.py", _SOURCE)
    name = ctx.unique_name("sim2real-xsvc-scorer-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))

    def create():
        try:
            return awslambda.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="scorer.score",
                Code={"ZipFile": buf.getvalue()},
                Timeout=15,
                Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            # A just-created execution role may not be assumable yet.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                return None
            raise

    created = _wait_for(ctx, create, lambda r: r is not None, what="CreateFunction", cap_s=90, every_s=5)
    ctx.on_cleanup(
        _teardown(lambda: awslambda.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    state = _wait_for(
        ctx,
        lambda: awslambda.get_function_configuration(FunctionName=name)["State"],
        lambda s: s in ("Active", "Failed"),
        what="function state",
        cap_s=90,
    )
    assert state == "Active", f"function settled in {state!r}, expected 'Active'"
    awslambda.add_permission(
        FunctionName=name,
        StatementId="evaluations",
        Action="lambda:InvokeFunction",
        Principal="bedrock-agentcore.amazonaws.com",
        SourceAccount=account,
    )
    return created["FunctionArn"]


def _evaluator(ctx, control, fn_arn, level):
    name = f"sim2real_{level.lower()}_{uuid.uuid4().hex[:10]}"
    created = control.create_evaluator(
        evaluatorName=name,
        level=level,
        evaluatorConfig={"codeBased": {"lambdaConfig": {"lambdaArn": fn_arn, "lambdaTimeoutInSeconds": 30}}},
        tags={"sim2real": CHECK},
    )
    evaluator_id = created["evaluatorId"]
    ctx.on_cleanup(lambda: _drop_evaluator(ctx, control, evaluator_id))
    status = _wait_for(
        ctx,
        lambda: control.get_evaluator(evaluatorId=evaluator_id)["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"),
        what=f"{level} evaluator status",
        cap_s=180,
    )
    assert status == "ACTIVE", f"the {level} evaluator settled in {status!r}, expected 'ACTIVE'"
    return evaluator_id, name


def _spans(session_id, trace_id, agent_span, tool_span):
    start = int(time.time() * 1_000_000_000)
    common = {"kind": "INTERNAL", "status": {"code": "OK"}, "scope": {"name": "strands-agents"}}
    return [
        {
            **common,
            "traceId": trace_id,
            "spanId": agent_span,
            "name": "invoke_agent ledger_agent",
            "startTimeUnixNano": start,
            "endTimeUnixNano": start + 2_000_000_000,
            "attributes": {
                "gen_ai.operation.name": "invoke_agent",
                "gen_ai.agent.name": "ledger_agent",
                "session.id": session_id,
            },
        },
        {
            **common,
            "traceId": trace_id,
            "spanId": tool_span,
            "parentSpanId": agent_span,
            "name": "execute_tool lookup_total",
            "startTimeUnixNano": start + 500_000_000,
            "endTimeUnixNano": start + 900_000_000,
            "attributes": {
                "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": "lookup_total",
                "gen_ai.tool.call.id": "call-" + tool_span,
                "session.id": session_id,
            },
        },
    ]


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A code-based evaluator's Lambda payload carries evaluationTarget.spanIds only when the
    evaluator is tool-level: a TOOL_CALL evaluator targeted by span receives only those span ids, a
    TRACE evaluator over the same spans receives the trace ids and no spanIds key.
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]

    fn_arn = _function(ctx, iam, awslambda, logs, account)
    tool_id, tool_name = _evaluator(ctx, control, fn_arn, "TOOL_CALL")
    trace_id_eval, trace_name = _evaluator(ctx, control, fn_arn, "TRACE")

    session_id = "ledger-session-" + uuid.uuid4().hex[:12]
    trace_id = uuid.uuid4().hex
    agent_span = uuid.uuid4().hex[:16]
    tool_span = uuid.uuid4().hex[:16]
    spans = _spans(session_id, trace_id, agent_span, tool_span)

    tool_results = data.evaluate(
        evaluatorId=tool_id,
        evaluationInput={"sessionSpans": spans},
        evaluationTarget={"spanIds": [tool_span]},
    )["evaluationResults"]
    assert len(tool_results) == 1, f"the TOOL_CALL evaluation returned {len(tool_results)} results: {tool_results!r}"
    tool_result = tool_results[0]
    assert "errorCode" not in tool_result, (
        f"the TOOL_CALL evaluation failed: {tool_result.get('errorCode')!r} {tool_result.get('errorMessage')!r}"
    )
    assert tool_result["label"] == "SPANS", (
        f"the tool-level Lambda payload carried no evaluationTarget.spanIds (label {tool_result['label']!r})"
    )
    seen = json.loads(tool_result["explanation"])
    assert (seen["evaluationLevel"], seen["evaluatorName"], seen["schemaVersion"]) == ("TOOL_CALL", tool_name, "1.0"), (
        f"the tool-level payload named level, evaluator and schema "
        f"{(seen['evaluationLevel'], seen['evaluatorName'], seen['schemaVersion'])!r}"
    )
    assert seen["spanIds"] == [tool_span], (
        f"the tool-level payload targeted span ids {seen['spanIds']!r}, expected the one requested span"
    )
    assert seen["targetKeys"] == ["spanIds"], (
        f"the tool-level evaluationTarget carried keys {seen['targetKeys']!r}, expected only spanIds"
    )
    assert seen["spanCount"] == len(spans), (
        f"the tool-level payload carried {seen['spanCount']} session spans, expected {len(spans)}"
    )

    trace_results = data.evaluate(
        evaluatorId=trace_id_eval,
        evaluationInput={"sessionSpans": spans},
        evaluationTarget={"traceIds": [trace_id]},
    )["evaluationResults"]
    assert len(trace_results) == 1, f"the TRACE evaluation returned {len(trace_results)} results: {trace_results!r}"
    trace_result = trace_results[0]
    assert "errorCode" not in trace_result, (
        f"the TRACE evaluation failed: {trace_result.get('errorCode')!r} {trace_result.get('errorMessage')!r}"
    )
    assert trace_result["label"] == "NO_SPANS", (
        f"the trace-level Lambda payload carried evaluationTarget.spanIds (label {trace_result['label']!r})"
    )
    seen = json.loads(trace_result["explanation"])
    assert (seen["evaluationLevel"], seen["evaluatorName"]) == ("TRACE", trace_name), (
        f"the trace-level payload named level and evaluator {(seen['evaluationLevel'], seen['evaluatorName'])!r}"
    )
    assert seen["traceIds"] == [trace_id] and seen["spanIds"] is None, (
        f"the trace-level payload targeted traceIds {seen['traceIds']!r} and spanIds {seen['spanIds']!r}, "
        "expected the requested trace and no span ids"
    )
    assert seen["targetKeys"] == ["traceIds"], (
        f"the trace-level evaluationTarget carried keys {seen['targetKeys']!r}, expected only traceIds"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
