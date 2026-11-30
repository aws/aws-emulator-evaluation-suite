"""code-based-evaluator-lambda-payload-carries-its-registered-level."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-based-evaluator-lambda-payload-carries-its-registered-level"
GROUP = "cross-service"
SERVICES = ["bedrock-agentcore", "lambda"]

_SCORER_SOURCE = '''
import json


def handler(event, context):
    """Score with the payload's own evaluationLevel as the label and report what else it carried."""
    seen = {
        "schemaVersion": event.get("schemaVersion"),
        "evaluatorId": event.get("evaluatorId"),
        "evaluatorName": event.get("evaluatorName"),
        "target": event.get("evaluationTarget"),
        "spanCount": len((event.get("evaluationInput") or {}).get("sessionSpans") or []),
    }
    return {"label": str(event.get("evaluationLevel")), "value": 1.0,
            "explanation": json.dumps(seen, sort_keys=True)}
'''


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """One Lambda registered as code-based evaluators at TRACE, TOOL_CALL and SESSION level receives
    each Evaluate call's payload with evaluationLevel equal to that evaluator's level, its own id
    and name, and the trace or span target only for the levels that take one.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    function_arn = _create_scorer(ctx, iam, awslambda)

    hexid = ctx.unique_name("").replace("-", "")
    trace_id = (hexid * 3)[:32]
    root_span = (hexid + "0" * 16)[:16]
    tool_span = (hexid[::-1] + "1" * 16)[:16]
    session_id = ctx.unique_name("sim2real-xsvc-evalsess-")
    spans = _session_spans(trace_id, root_span, tool_span, session_id)

    targets = {
        "TRACE": {"traceIds": [trace_id]},
        "TOOL_CALL": {"spanIds": [tool_span]},
        "SESSION": None,
    }
    for level, target in targets.items():
        name = f"sim2real_{level.lower()}_{hexid[:10]}"
        evaluator_id = _create_evaluator(ctx, control, name, level, function_arn)
        request = {"evaluatorId": evaluator_id, "evaluationInput": {"sessionSpans": spans}}
        if target is not None:
            request["evaluationTarget"] = target
        results = agentcore.evaluate(**request)["evaluationResults"]
        assert len(results) == 1, (
            f"Evaluate with the {level} evaluator returned {len(results)} results, expected 1: "
            f"{results!r}"
        )
        result = results[0]
        assert "errorCode" not in result, (
            f"the {level} evaluation failed: {result.get('errorCode')!r} "
            f"{result.get('errorMessage')!r}"
        )
        assert result["evaluatorId"] == evaluator_id, (
            f"the {level} result names evaluator {result['evaluatorId']!r}, expected the one "
            "CreateEvaluator returned"
        )
        assert result.get("label") == level, (
            f"the Lambda scored the {level} evaluator's payload with evaluationLevel "
            f"{result.get('label')!r}, expected {level!r}"
        )
        seen = json.loads(result["explanation"])
        assert seen["schemaVersion"] == "1.0", (
            f"the {level} payload carried schemaVersion {seen['schemaVersion']!r}, expected '1.0'"
        )
        assert (seen["evaluatorId"], seen["evaluatorName"]) == (evaluator_id, name), (
            f"the {level} payload named evaluator {seen['evaluatorId']!r}/{seen['evaluatorName']!r}, "
            f"expected the evaluator's own id and the name {name!r}"
        )
        assert seen["spanCount"] == len(spans), (
            f"the {level} payload carried {seen['spanCount']} session spans, expected {len(spans)}"
        )
        if level == "SESSION":
            assert not seen["target"], (
                f"the SESSION payload carried evaluationTarget {seen['target']!r}, expected none"
            )
        elif level == "TRACE":
            assert seen["target"]["traceIds"] == [trace_id], (
                f"the TRACE payload targets traces {seen['target'].get('traceIds')!r}, expected "
                "the one trace Evaluate named"
            )
        else:
            assert seen["target"]["spanIds"] == [tool_span], (
                f"the TOOL_CALL payload targets spans {seen['target'].get('spanIds')!r}, expected "
                "the one tool span Evaluate named"
            )


def _session_spans(trace_id, root_span, tool_span, session_id):
    """One agent turn and one tool call inside it, as instrumented agent spans."""
    start = time.time_ns()
    common = {"session.id": session_id}
    return [
        {
            "traceId": trace_id, "spanId": root_span, "name": "invoke_agent ParcelAgent",
            "kind": "INTERNAL", "startTimeUnixNano": start, "endTimeUnixNano": start + 3_000_000_000,
            "attributes": {**common, "gen_ai.operation.name": "invoke_agent",
                           "gen_ai.agent.name": "ParcelAgent"},
            "status": {"code": "OK"}, "scope": {"name": "strands-agents"},
        },
        {
            "traceId": trace_id, "spanId": tool_span, "parentSpanId": root_span,
            "name": "execute_tool lookup_parcel", "kind": "INTERNAL",
            "startTimeUnixNano": start + 1_000_000_000, "endTimeUnixNano": start + 2_000_000_000,
            "attributes": {**common, "gen_ai.operation.name": "execute_tool",
                           "gen_ai.tool.name": "lookup_parcel"},
            "status": {"code": "OK"}, "scope": {"name": "strands-agents"},
        },
    ]


def _budget(ctx, cap_s, floor_s=10.0, reserve_s=45.0):
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - reserve_s))


def _poll(ctx, read, done, *, what, cap_s, step_s=2.0):
    """Read until done(value) holds, raising with the last value when the budget runs out."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    value = read()
    while not done(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached in time; last read {value!r}")
        time.sleep(step_s)
        value = read()
    return value


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create_scorer(ctx, iam, awslambda):
    role = ctx.unique_name("sim2real-xsvc-scorer-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("scorer.py", _SCORER_SOURCE)
    name = ctx.unique_name("sim2real-xsvc-scorer-")
    params = dict(
        FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="scorer.handler",
        Code={"ZipFile": archive.getvalue()}, Timeout=30, Tags={"sim2real": CHECK},
    )
    deadline = time.monotonic() + _budget(ctx, 90)
    attempt = 0
    while True:
        try:
            arn = awslambda.create_function(**params)["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A just-created execution role is refused until IAM propagates it to Lambda.
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err.get("Message", "")
                    or attempt >= 9 or time.monotonic() >= deadline):
                raise
            attempt += 1
            time.sleep(min(2.0 * attempt, 8.0))  # poll-interval: IAM propagation backoff
    ctx.on_cleanup(_teardown(
        lambda: awslambda.delete_function(FunctionName=name), "ResourceNotFoundException"))
    state = _poll(
        ctx, lambda: awslambda.get_function_configuration(FunctionName=name)["State"],
        lambda s: s in ("Active", "Failed"), what=f"function {name} leaving Pending", cap_s=90,
    )
    assert state == "Active", f"function {name} settled in State {state!r}, expected 'Active'"
    awslambda.add_permission(
        FunctionName=name, StatementId="agentcore-evaluations", Action="lambda:InvokeFunction",
        Principal="bedrock-agentcore.amazonaws.com", SourceAccount=ctx.account,
    )
    return arn


def _create_evaluator(ctx, control, name, level, function_arn):
    evaluator_id = control.create_evaluator(
        evaluatorName=name, level=level,
        evaluatorConfig={"codeBased": {"lambdaConfig": {
            "lambdaArn": function_arn, "lambdaTimeoutInSeconds": 30}}},
        tags={"sim2real": CHECK},
    )["evaluatorId"]
    ctx.on_cleanup(lambda eid=evaluator_id: _delete_evaluator(control, eid))
    assert re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}", evaluator_id), (
        f"CreateEvaluator evaluatorId of length {len(evaluator_id)} for the {level} evaluator is "
        f"not <name>-<10 alphanumerics>"
    )
    status = _poll(
        ctx, lambda: control.get_evaluator(evaluatorId=evaluator_id)["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"), what=f"{level} evaluator settling", cap_s=120,
    )
    assert status == "ACTIVE", f"the {level} evaluator settled at {status!r}, expected 'ACTIVE'"
    return evaluator_id


def _delete_evaluator(control, evaluator_id):
    """Delete the evaluator and wait until it reads as not found."""
    try:
        control.delete_evaluator(evaluatorId=evaluator_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 40
    while True:
        try:
            control.get_evaluator(evaluatorId=evaluator_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"teardown: evaluator {evaluator_id} still present")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
