"""evaluate-span-level-reference-input-rejected-for-tool-call-evaluator."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "evaluate-span-level-reference-input-rejected-for-tool-call-evaluator"
GROUP = "code-based-evaluation"
SERVICES = ["bedrock-agentcore", "lambda"]

# The evaluator reports which reference inputs and which target it was handed.
_EVALUATOR_SOURCE = '''
import json


def handler(event, context):
    refs = event.get("evaluationReferenceInputs") or []
    texts = sorted((r.get("expectedResponse") or {}).get("text", "") for r in refs)
    target = event.get("evaluationTarget") or {}
    sessions = sorted({
        s.get("attributes", {}).get("session.id")
        for s in (event.get("evaluationInput") or {}).get("sessionSpans") or []
    })
    print("evaluated sessions " + json.dumps(sessions))
    report = {
        "level": event.get("evaluationLevel"),
        "spanIds": target.get("spanIds"),
        "references": texts,
    }
    return {"label": "PASS", "value": 1.0, "explanation": json.dumps(report, sort_keys=True)}
'''

_TRACE = "5f1c3a9e2b7d4c6a8e0f1a2b3c4d5e6f"
_ROOT_SPAN = "1a2b3c4d5e6f7081"
_TARGET_SPAN = "a1b2c3d4e5f60718"
_OTHER_SPAN = "0f1e2d3c4b5a6978"


def _span(session_id: str, span_id: str, parent: str | None, name: str, attrs: dict, start: int):
    """One OpenTelemetry span record in the shape AgentCore observability writes."""
    record = {
        "traceId": _TRACE,
        "spanId": span_id,
        "name": name,
        "kind": "INTERNAL",
        "startTimeUnixNano": start,
        "endTimeUnixNano": start + 1_000_000,
        "durationNano": 1_000_000,
        "attributes": {"session.id": session_id, **attrs},
        "status": {"code": "OK"},
        "resource": {"attributes": {"service.name": "sample-agent.DEFAULT"}},
        "scope": {"name": "strands.telemetry.tracer"},
    }
    if parent:
        record["parentSpanId"] = parent
    return record


def _tool_span(session_id: str, span_id: str, tool: str, start: int):
    return _span(session_id, span_id, _ROOT_SPAN, f"execute_tool {tool}", {
        "gen_ai.operation.name": "execute_tool",
        "gen_ai.tool.name": tool,
        "gen_ai.tool.call.id": f"call-{span_id}",
    }, start)


def _budget(ctx, cap_s: float, floor_s: float = 30.0) -> float:
    """A wait bounded by the runner's remaining time, never below a floor."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 90.0))


def _until(ctx, read, done, *, cap_s: float, what: str, pause_s: float = 2.0):
    """Read until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} when the wait ended")
        time.sleep(pause_s)
        value = read()
    return value


def _teardown(undo, *gone_codes: str):
    """A cleanup that treats only the resource's own not-found codes as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 120.0) -> None:
    """Delete ``name`` until several reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2.0)


def _role(ctx, iam, service: str, actions: list[str], resources: list[str]) -> str:
    """A role the given service principal may assume, with one inline grant."""
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": service},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resources}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"
    ))
    return arn


def _function(ctx, lam, logs, role_arn: str, source: str) -> str:
    """A Python function from ``source``; returns its ARN once Active."""
    name = ctx.unique_name("sim2real-xsvc-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    attempts = 0
    while True:
        attempts += 1
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="app.handler", Code={"ZipFile": blob.getvalue()}, Timeout=20,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is not assumable by Lambda until IAM propagates it.
            waiting = exc.response["Error"]["Code"] == "InvalidParameterValueException"
            if not waiting or attempts >= 10 or (ctx.time_left() or 999) < 120:
                raise
            time.sleep(min(2 * attempts, 10))
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"
    ))
    state = _until(
        ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
        lambda s: s != "Pending", cap_s=120, what=f"function {name} state",
    )
    assert state == "Active", f"function {name} settled at {state!r}, expected 'Active'"
    return arn


def _status_or_none(read):
    """The resource's status, or None once it reads as not found."""
    try:
        return read()["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _delete_until_gone(read, delete, what: str) -> None:
    """Delete once out of a transitional status, then wait with backoff until it reads as gone."""
    busy = ("CREATING", "UPDATING", "SYNCHRONIZING", "DELETING")
    for attempt in range(10):
        status = _status_or_none(read)
        if status is None:
            return
        if status not in busy:
            try:
                delete()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
        time.sleep(min(2 ** attempt, 15))
    if _status_or_none(read) is not None:
        raise AssertionError(f"{what} still present after teardown")


def _session_lines(logs, group: str, session_id: str) -> list:
    """Log events of ``group`` naming ``session_id``; none while the group does not exist yet."""
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{session_id}"'
        )
        return [e["message"] for page in pages for e in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _absent_for(observe, latency_s: float) -> list:
    """Everything ``observe()`` returned over max(10 s, 3 x the positive latency)."""
    deadline = time.monotonic() + max(10.0, 3.0 * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(2.0)


def _session_spans(session_id: str) -> list:
    start = 1_767_225_600_000_000_000
    return [
        _span(session_id, _ROOT_SPAN, None, "invoke_agent sample-agent", {
            "gen_ai.operation.name": "invoke_agent",
        }, start),
        _tool_span(session_id, _TARGET_SPAN, "lookup_order", start + 2_000_000),
        _tool_span(session_id, _OTHER_SPAN, "cancel_order", start + 4_000_000),
    ]


def _ref(session_id: str, text: str, **ids) -> dict:
    return {
        "context": {"spanContext": {"sessionId": session_id, **ids}},
        "expectedResponse": {"text": text},
    }


def _error(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected Evaluate to be refused, but it answered {result!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Evaluate refuses a span-level reference input (one whose context names a spanId) before it
    invokes a TOOL_CALL code-based evaluator, which otherwise gets the session-level references.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    fn_role = _role(
        ctx, iam, "lambda.amazonaws.com",
        ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        [f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/sim2real-xsvc-fn-*"],
    )
    fn_arn = _function(ctx, lam, logs, fn_role, _EVALUATOR_SOURCE)
    group = f"/aws/lambda/{fn_arn.split(':')[-1]}"
    lam.add_permission(
        FunctionName=fn_arn, StatementId="agentcore-evaluations",
        Action="lambda:InvokeFunction", Principal="bedrock-agentcore.amazonaws.com",
        SourceAccount=ctx.account,
    )

    created = ctl.create_evaluator(
        evaluatorName=ctx.unique_name("sim2real_xsvc_eval_"),
        level="TOOL_CALL",
        evaluatorConfig={"codeBased": {"lambdaConfig": {
            "lambdaArn": fn_arn, "lambdaTimeoutInSeconds": 30,
        }}},
        tags={"sim2real": CHECK},
    )
    evaluator_id = created["evaluatorId"]
    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: ctl.get_evaluator(evaluatorId=evaluator_id),
        lambda: ctl.delete_evaluator(evaluatorId=evaluator_id),
        f"evaluator {evaluator_id}",
    ))
    status = _until(
        ctx, lambda: ctl.get_evaluator(evaluatorId=evaluator_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING"), cap_s=180, what="evaluator status",
    )
    assert status == "ACTIVE", f"evaluator settled at {status!r}, expected 'ACTIVE'"

    def evaluate(session_id: str, references: list) -> dict:
        return data.evaluate(
            evaluatorId=evaluator_id,
            evaluationInput={"sessionSpans": _session_spans(session_id)},
            evaluationTarget={"spanIds": [_TARGET_SPAN]},
            evaluationReferenceInputs=references,
        )

    def handed(answer: dict) -> dict:
        results = answer["evaluationResults"]
        assert len(results) == 1, f"Evaluate returned {len(results)} results: {results!r}"
        result = results[0]
        assert "errorCode" not in result, (
            f"the evaluator reported {result.get('errorCode')!r}: {result.get('errorMessage')!r}"
        )
        assert result["evaluatorId"] == evaluator_id and result["label"] == "PASS", (
            f"the result names evaluator {result['evaluatorId']!r}, label {result.get('label')!r}"
        )
        return json.loads(result["explanation"])

    expected = {"level": "TOOL_CALL", "spanIds": [_TARGET_SPAN], "references": ["ref-session"]}

    # Positive control: session- and trace-level references are accepted, and the Lambda runs.
    first = ctx.unique_name("session-")
    started = time.monotonic()
    seen = handed(evaluate(first, [_ref(first, "ref-session"), _ref(first, "ref-trace", traceId=_TRACE)]))
    assert seen == expected, f"the evaluator Lambda was handed {seen!r}, expected {expected!r}"
    _until(ctx, lambda: _session_lines(logs, group, first), bool, cap_s=120,
           what="the positive evaluation's log line")
    latency = time.monotonic() - started

    # Break one thing: the second reference names the target spanId.
    refused = ctx.unique_name("session-")
    got = _error(lambda: evaluate(refused, [
        _ref(refused, "ref-session"),
        _ref(refused, "ref-target-span", traceId=_TRACE, spanId=_TARGET_SPAN),
    ]))
    want = (
        "ValidationException",
        "Invalid evaluation reference input at index 1. Span-level reference inputs are not "
        "currently supported. Remove the spanId from the context, or use a session-level or "
        "trace-level context.",
    )
    assert got == want, f"a span-level reference input was answered {got!r}, expected {want!r}"
    leaked = _absent_for(lambda: _session_lines(logs, group, refused), latency)
    assert leaked == [], f"the refused evaluation still invoked the evaluator: {leaked!r}"

    # Restore: the same call without the spanId is evaluated.
    again = ctx.unique_name("session-")
    seen = handed(evaluate(again, [
        _ref(again, "ref-session"), _ref(again, "ref-target-span", traceId=_TRACE),
    ]))
    assert seen == expected, f"the restored evaluation handed {seen!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
