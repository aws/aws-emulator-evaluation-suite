"""session-level-code-evaluator-given-trace-ids-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-level-code-evaluator-given-trace-ids-rejected"
GROUP = "code-based-evaluator"
SERVICES = ["bedrock-agentcore", "lambda"]

# Reports the level and target it was invoked with and logs the request's marker attribute.
_REPORTER = '''
import json


def handler(event, context):
    markers = sorted({(s.get("attributes") or {}).get("check.marker", "") for s in
                      event["evaluationInput"]["sessionSpans"]})
    print("INVOKED " + " ".join(markers))
    seen = {"level": event.get("evaluationLevel"), "target": event.get("evaluationTarget")}
    return {"label": "SEEN", "explanation": json.dumps(seen, sort_keys=True)}
'''
_FIRST_TRACE = "6e0c63257de34c926f9efcd03927272e"
_SECOND_TRACE = "b9c7c989f97918e1c4b7e8a3f2d1c0b9"


def _spans(session, marker):
    spans = []
    for index, trace_id in enumerate((_FIRST_TRACE, _SECOND_TRACE)):
        start = 1761200000000000000 + index * 10000000000
        spans.append(
            {
                "traceId": trace_id,
                "spanId": f"{index + 1:016x}",
                "name": "invoke_agent FrontDesk",
                "kind": "INTERNAL",
                "scope": {"name": "frontdesk.agent", "version": "1"},
                "startTimeUnixNano": start,
                "endTimeUnixNano": start + 1000000000,
                "durationNano": 1000000000,
                "attributes": {
                    "gen_ai.operation.name": "invoke_agent",
                    "gen_ai.agent.name": "FrontDesk",
                    "session.id": session,
                    "check.marker": marker,
                },
                "status": {"code": "OK"},
            }
        )
    return spans


def _error(fn):
    """The (code, message) ``fn`` raises; an unexpected success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _log_lines(logs, group, pattern):
    """Every message in ``group`` matching ``pattern``; none while the group does not exist."""
    lines = []
    try:
        for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=pattern
        ):
            lines.extend(e["message"] for e in page["events"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return lines


def _invocations(logs, group, marker):
    """Log lines in which the function recorded an invocation carrying ``marker``."""
    return _log_lines(logs, group, f'"INVOKED {marker}"')


def _latency(observe, start, *, budget_s):
    """``(seconds, result)`` from ``start`` until ``observe()`` first returns something truthy."""
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the positive control saw nothing in {budget_s}s")
        time.sleep(2)


# CloudWatch Logs can deliver a line tens of seconds after the invocation that wrote it.
def _absent_for(observe, latency_s, *, factor=3.0, floor_s=45.0):
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, factor * latency_s)
    seen = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(2)


def _make_evaluator(ctx, control, function_arn, level):
    created = control.create_evaluator(
        evaluatorName="sim2real_" + ctx.unique_name("").replace("-", ""),
        level=level,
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
        what=f"{level} evaluator {evaluator_id} status",
        budget_s=_budget(ctx, 120.0),
    )
    assert status == "ACTIVE", f"{level} evaluator {evaluator_id} settled at {status!r}, expected 'ACTIVE'"
    return evaluator_id


def _seen(result):
    assert "errorCode" not in result, f"the evaluation returned an error: {result!r}"
    return json.loads(result["explanation"])


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A SESSION-level code-based evaluator is invoked with no evaluation target and refuses
    traceIds, without invoking its function; a TRACE-level one receives the requested trace id.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    function_name = ctx.unique_name("sim2real-xsvc-lvl-")
    group = f"/aws/lambda/{function_name}"
    role_name = ctx.unique_name("sim2real-xsvc-lvl-")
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
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.client('sts').get_caller_identity()['Account']}:log-group:{group}"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="write-own-logs",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "logs:CreateLogGroup", "Resource": group_arn},
                    {
                        "Effect": "Allow",
                        "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                        "Resource": f"{group_arn}:*",
                    },
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="write-own-logs"),
            "NoSuchEntity",
        )
    )

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("reporter.py", _REPORTER)
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    function_arn = None
    for attempt in range(10):
        try:
            function_arn = awslambda.create_function(
                FunctionName=function_name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="reporter.handler",
                Code={"ZipFile": archive.getvalue()},
                Timeout=20,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is not assumable at once; only that refusal is retried.
            message = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in message:
                raise
            if attempt == 9 or _time_left(ctx, 999) < 120:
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

    trace_evaluator = _make_evaluator(ctx, control, function_arn, "TRACE")
    session_evaluator = _make_evaluator(ctx, control, function_arn, "SESSION")
    session = ctx.unique_name("frontdesk-session-")

    # The legal neighbour: a TRACE-level evaluator takes traceIds and receives exactly that trace.
    trace_marker = ctx.unique_name("m")
    traced = data.evaluate(
        evaluatorId=trace_evaluator,
        evaluationInput={"sessionSpans": _spans(session, trace_marker)},
        evaluationTarget={"traceIds": [_SECOND_TRACE]},
    )["evaluationResults"]
    assert len(traced) == 1, f"a one-trace TRACE evaluation returned {len(traced)} results: {traced!r}"
    observed = _seen(traced[0])
    assert observed == {"level": "TRACE", "target": {"traceIds": [_SECOND_TRACE]}}, (
        f"the TRACE-level function was invoked with {observed!r}, expected level TRACE and "
        f"target traceIds [{_SECOND_TRACE!r}]"
    )
    assert traced[0]["context"]["spanContext"].get("traceId") == _SECOND_TRACE, (
        f"the TRACE result's context {traced[0]['context']!r} does not name the targeted trace"
    )

    # A SESSION-level evaluator with no target receives no evaluation target at all.
    control_marker = ctx.unique_name("m")
    issued = time.monotonic()
    whole = data.evaluate(
        evaluatorId=session_evaluator,
        evaluationInput={"sessionSpans": _spans(session, control_marker)},
    )["evaluationResults"]
    assert len(whole) == 1, f"a SESSION evaluation returned {len(whole)} results: {whole!r}"
    observed = _seen(whole[0])
    assert observed == {"level": "SESSION", "target": None}, (
        f"the SESSION-level function was invoked with {observed!r}, expected level SESSION and no target"
    )
    latency, _ = _latency(
        lambda: _invocations(logs, group, control_marker), issued, budget_s=_budget(ctx, 120.0)
    )

    # The one broken thing: the same SESSION-level request names traceIds.
    refused_marker = ctx.unique_name("m")
    code, message = _error(
        lambda: data.evaluate(
            evaluatorId=session_evaluator,
            evaluationInput={"sessionSpans": _spans(session, refused_marker)},
            evaluationTarget={"traceIds": [_SECOND_TRACE]},
        )
    )
    # The message names the evaluator; compare it with that captured id held as a placeholder.
    message = (message or "").replace(session_evaluator, "<evaluatorId>")
    expected_message = (
        "Evaluator <evaluatorId> (level: SESSION) cannot be used with traceIds. "
        "Only TRACE level evaluators are allowed with traceIds."
    )
    assert (code, message) == ("ValidationException", expected_message), (
        f"a SESSION-level evaluation with traceIds was refused {(code, message)!r}, expected "
        f"{('ValidationException', expected_message)!r}"
    )
    stray = _absent_for(lambda: _invocations(logs, group, refused_marker), latency)
    assert stray == [], f"the refused evaluation still invoked the function: {stray!r}"
    # Independently of what the handler printed, the runtime's own REPORT lines count every
    # invocation: there are exactly as many as the two accepted evaluations produced.
    accepted = _invocations(logs, group, trace_marker) + _invocations(logs, group, control_marker)
    reports = _log_lines(logs, group, '"REPORT RequestId"')
    assert len(reports) == len(accepted), (
        f"the function's runtime reported {len(reports)} invocations, but only {len(accepted)} came "
        "from the accepted evaluations"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
