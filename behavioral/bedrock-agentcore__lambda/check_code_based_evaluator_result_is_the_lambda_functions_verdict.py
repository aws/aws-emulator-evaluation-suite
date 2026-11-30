"""code-based-evaluator-result-is-the-lambda-functions-verdict."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-based-evaluator-result-is-the-lambda-functions-verdict"
GROUP = "code-based-evaluator"
SERVICES = ["bedrock-agentcore", "lambda"]

# Sums order.total over the spans of the targeted trace and compares it to the function's LIMIT.
_SCORER = '''
import os


def handler(event, context):
    spans = event["evaluationInput"]["sessionSpans"]
    wanted = set((event.get("evaluationTarget") or {}).get("traceIds") or [])
    totals = [(s.get("attributes") or {}).get("order.total") for s in spans if s["traceId"] in wanted]
    missing = sum(1 for t in totals if t is None)
    if missing or not totals:
        return {"errorCode": "TOTAL_MISSING",
                "errorMessage": "%d span(s) in the trace carry no order.total" % missing}
    amount = sum(float(t) for t in totals)
    limit = float(os.environ["LIMIT"])
    return {
        "label": "WITHIN" if amount <= limit else "OVER",
        "value": amount,
        "explanation": "%s: %.2f against %.2f" % (os.environ["SCORER_TAG"], amount, limit),
    }
'''
_TRACE_SMALL = "0af7651916cd43dd8448eb211c80319c"
_TRACE_LARGE = "4bf92f3577b34da6a3ce929d0e0e4736"
_TRACE_BARE = "a3ce929d0e0e47364bf92f3577b34da6"


def _span(trace_id, span_id, session, total, offset_s):
    attributes = {
        "gen_ai.operation.name": "invoke_agent",
        "gen_ai.agent.name": "CheckoutDesk",
        "session.id": session,
    }
    if total is not None:
        attributes["order.total"] = total
    start = 1761000000000000000 + offset_s * 1000000000
    return {
        "traceId": trace_id,
        "spanId": span_id,
        "name": "invoke_agent CheckoutDesk",
        "kind": "INTERNAL",
        "scope": {"name": "checkout.agent", "version": "1"},
        "startTimeUnixNano": start,
        "endTimeUnixNano": start + 2000000000,
        "durationNano": 2000000000,
        "attributes": attributes,
        "status": {"code": "OK"},
    }


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 30.0))


def _wait_for(read, done, *, what, budget_s):
    deadline = time.monotonic() + budget_s
    seen = read()
    while not done(seen):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: still {seen!r} when the wait ran out")
        time.sleep(2)
        seen = read()
    return seen


def _reap_log_group(logs, name, *, reads=2, interval_s=2.0, budget_s=30.0):
    """Delete ``name`` until consecutive reads find it absent; raise if it keeps coming back."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _drop_evaluator(ctx, control, evaluator_id):
    try:
        control.delete_evaluator(evaluatorId=evaluator_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 5.0)))
    while True:
        try:
            status = control.get_evaluator(evaluatorId=evaluator_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"evaluator {evaluator_id} still {status!r} after its delete")
        time.sleep(2)


def _results_by_trace(response):
    by_trace = {}
    for result in response["evaluationResults"]:
        trace_id = result["context"]["spanContext"].get("traceId")
        assert trace_id not in by_trace, f"two results for trace {trace_id!r}: {response!r}"
        by_trace[trace_id] = result
    return by_trace


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A code-based evaluator's results are what its own Lambda function computed from the spans:
    its label, value and explanation, its error code and message, and a new verdict after the
    function's configuration changes.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    role_name = ctx.unique_name("sim2real-xsvc-eval-")
    role_arn = iam.create_role(
        RoleName=role_name,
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
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    scorer_tag = ctx.unique_name("scorer-")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("scorer.py", _SCORER)
    function_name = ctx.unique_name("sim2real-xsvc-eval-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function_name}"))
    function_arn = None
    for attempt in range(10):
        try:
            function_arn = awslambda.create_function(
                FunctionName=function_name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="scorer.handler",
                Code={"ZipFile": archive.getvalue()},
                Timeout=20,
                Environment={"Variables": {"LIMIT": "50", "SCORER_TAG": scorer_tag}},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is not assumable at once; only that refusal is retried.
            message = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in message:
                raise
            if attempt == 9 or (ctx.time_left() or 999) < 120:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _teardown(
            lambda: awslambda.delete_function(FunctionName=function_name), "ResourceNotFoundException"
        )
    )
    state = _wait_for(
        lambda: awslambda.get_function_configuration(FunctionName=function_name)["State"],
        lambda s: s in ("Active", "Failed"),
        what=f"function {function_name} state",
        budget_s=_budget(ctx, 120.0),
    )
    assert state == "Active", f"function {function_name} reached State {state!r}, expected 'Active'"

    evaluator_name = "sim2real_" + ctx.unique_name("").replace("-", "")
    created = control.create_evaluator(
        evaluatorName=evaluator_name,
        level="TRACE",
        evaluatorConfig={
            "codeBased": {"lambdaConfig": {"lambdaArn": function_arn, "lambdaTimeoutInSeconds": 30}}
        },
        tags={"sim2real": CHECK},
    )
    evaluator_id = created["evaluatorId"]
    ctx.on_cleanup(lambda: _drop_evaluator(ctx, control, evaluator_id))
    status = _wait_for(
        lambda: control.get_evaluator(evaluatorId=evaluator_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING"),
        what=f"evaluator {evaluator_id} status",
        budget_s=_budget(ctx, 120.0),
    )
    assert status == "ACTIVE", f"evaluator {evaluator_id} settled at {status!r}, expected 'ACTIVE'"
    described = control.get_evaluator(evaluatorId=evaluator_id)
    stored_arn = described["evaluatorConfig"]["codeBased"]["lambdaConfig"]["lambdaArn"]
    assert stored_arn == function_arn, (
        f"GetEvaluator names function {stored_arn!r}, expected the configured {function_arn!r}"
    )

    session = ctx.unique_name("checkout-session-")
    spans = [
        _span(_TRACE_SMALL, "00f067aa0ba902b7", session, "12.50", 0),
        _span(_TRACE_SMALL, "00f067aa0ba902b8", session, "20.00", 3),
        _span(_TRACE_LARGE, "53995c3f42cd8ad8", session, "80.00", 10),
        _span(_TRACE_BARE, "7a2190356c3fc94b", session, None, 20),
    ]

    def evaluate():
        return _results_by_trace(
            data.evaluate(evaluatorId=evaluator_id, evaluationInput={"sessionSpans": spans})
        )

    first = evaluate()
    assert sorted(first) == sorted([_TRACE_SMALL, _TRACE_LARGE, _TRACE_BARE]), (
        f"a TRACE-level evaluation scored traces {sorted(first)!r}, expected one result per trace"
    )
    for trace_id, label, amount in ((_TRACE_SMALL, "WITHIN", 32.5), (_TRACE_LARGE, "OVER", 80.0)):
        result = first[trace_id]
        observed = (result.get("label"), result.get("value"), result.get("explanation"))
        expected = (label, amount, f"{scorer_tag}: {amount:.2f} against 50.00")
        assert observed == expected, (
            f"trace {trace_id} scored (label, value, explanation) {observed!r}, expected the "
            f"function's verdict {expected!r}"
        )
        assert "errorCode" not in result, f"trace {trace_id} also carries an error: {result!r}"
        assert result["evaluatorId"] == evaluator_id, (
            f"trace {trace_id} result names evaluator {result['evaluatorId']!r}, expected {evaluator_id!r}"
        )
        assert result["context"]["spanContext"].get("sessionId") == session, (
            f"trace {trace_id} result context {result['context']!r} does not name session {session!r}"
        )
    bare = first[_TRACE_BARE]
    observed_error = (bare.get("errorCode"), bare.get("errorMessage"))
    expected_error = ("TOTAL_MISSING", "1 span(s) in the trace carry no order.total")
    assert observed_error == expected_error, (
        f"the trace without totals scored {observed_error!r}, expected the function's error "
        f"{expected_error!r}: {bare!r}"
    )
    assert "label" not in bare and "value" not in bare, (
        f"the function's error response still produced a label or value: {bare!r}"
    )

    awslambda.update_function_configuration(
        FunctionName=function_name,
        Environment={"Variables": {"LIMIT": "100", "SCORER_TAG": scorer_tag}},
    )
    update = _wait_for(
        lambda: awslambda.get_function_configuration(FunctionName=function_name)["LastUpdateStatus"],
        lambda s: s in ("Successful", "Failed"),
        what=f"function {function_name} configuration update",
        budget_s=_budget(ctx, 120.0),
    )
    assert update == "Successful", f"the function's update ended {update!r}, expected 'Successful'"

    second = evaluate()
    large = second[_TRACE_LARGE]
    observed = (large.get("label"), large.get("value"), large.get("explanation"))
    expected = ("WITHIN", 80.0, f"{scorer_tag}: 80.00 against 100.00")
    assert observed == expected, (
        f"after the function's limit rose to 100 the 80.00 trace scored {observed!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
