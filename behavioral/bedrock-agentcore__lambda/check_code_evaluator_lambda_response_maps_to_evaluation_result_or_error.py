"""code-evaluator-lambda-response-maps-to-evaluation-result-or-error."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-evaluator-lambda-response-maps-to-evaluation-result-or-error"
GROUP = "evaluators"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"

# The evaluator reads the mode the session's span carries and answers in the success format, the
# error format or neither; the success answer is computed from the payload it was handed.
_EVALUATOR_SOURCE = """
def handler(event, context):
    spans = (event.get("evaluationInput") or {}).get("sessionSpans") or []
    modes = [((s.get("attributes") or {}).get("probe.mode")) for s in spans if isinstance(s, dict)]
    mode = next((m for m in modes if m), None)
    nonce = next(((s.get("attributes") or {}).get("probe.nonce") for s in spans if isinstance(s, dict)), "")
    if mode == "success":
        return {
            "label": "LBL_" + nonce,
            "value": 0.375,
            "explanation": "level=%s spans=%d name=%s" % (
                event.get("evaluationLevel"), len(spans), event.get("evaluatorName")),
        }
    if mode == "error":
        return {"errorCode": "PROBE_REFUSED", "errorMessage": "refused " + nonce}
    return {"verdict": "neither format " + nonce}
"""


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=1.0, budget_s=20.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise otherwise."""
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


def _wait(ctx, probe, done, *, want, cap_s):
    """Poll ``probe`` until ``done`` holds, within ``cap_s`` and the check's remaining time."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + budget
    seen = probe()
    while not done(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"{want}: not reached within {budget:.0f}s; last saw {seen!r}")
        time.sleep(2.0)
        seen = probe()
    return seen


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", source)
    return buf.getvalue()


def _role(ctx, iam, prefix, service, statements):
    """A role ``service`` may assume, carrying one inline policy of ``statements``."""
    name = ctx.unique_name(prefix)[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(
            RoleName=name,
            PolicyName="inline",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
        ctx.on_cleanup(
            _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity")
        )
    return arn


def _function(ctx, lam, logs, role_arn, prefix, source):
    """A function running ``source``; its log group is reaped after the function is deleted."""
    name = ctx.unique_name(prefix)[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))

    def create():
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime=_RUNTIME,
                Role=role_arn,
                Handler="main.handler",
                Code={"ZipFile": _zip(source)},
                Timeout=15,
                Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            # A just-created execution role is not assumable at once; only that refusal is retried.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and "assume" in str(exc):
                return None
            raise

    created = _wait(ctx, create, lambda r: r is not None, want=f"function {name} created", cap_s=90)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    state = _wait(
        ctx,
        lambda: lam.get_function_configuration(FunctionName=name)["State"],
        lambda s: s in ("Active", "Failed"),
        want=f"function {name} settled",
        cap_s=90,
    )
    assert state == "Active", f"function {name} settled at {state!r}, expected 'Active'"
    return created["FunctionArn"], name


def _gone(read, delete, *, budget_s=45.0):
    """Delete once the resource is out of a transitional status, then wait for ResourceNotFound."""
    deadline = time.monotonic() + budget_s
    sent = False
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"):
            try:
                delete()
                sent = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"teardown: resource still present at status {status!r} after {budget_s}s")
        time.sleep(2.0)


def _span(session_id, mode, nonce, salt):
    """One OpenTelemetry span of a session, carrying the evaluator's mode and nonce."""
    now = time.time_ns()
    return {
        "traceId": f"{salt:032x}",
        "spanId": f"{salt:016x}",
        "name": "probe.turn",
        "kind": "SPAN_KIND_INTERNAL",
        "startTimeUnixNano": now - 1_000_000,
        "endTimeUnixNano": now,
        "scope": {"name": "opentelemetry.instrumentation.probe"},
        "attributes": {"session.id": session_id, "probe.mode": mode, "probe.nonce": nonce},
        "status": {"code": "OK"},
    }


def _evaluate(data, evaluator_id, spans):
    results = data.evaluate(evaluatorId=evaluator_id, evaluationInput={"sessionSpans": spans})["evaluationResults"]
    assert len(results) == 1, f"Evaluate returned {len(results)} results for one session, expected 1: {results!r}"
    return results[0]


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A code-based evaluator's success answer (label, value, explanation) and its error answer
    (errorCode, errorMessage) become the Evaluate result for the session as the function returned
    them. Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    fn_role = _role(ctx, iam, "sim2real-xsvc-eval-fn-", "lambda.amazonaws.com", [])
    fn_arn, fn_name = _function(ctx, lam, logs, fn_role, "sim2real-xsvc-eval-", _EVALUATOR_SOURCE)
    lam.add_permission(
        FunctionName=fn_name,
        StatementId="agentcore-evaluations",
        Action="lambda:InvokeFunction",
        Principal="bedrock-agentcore.amazonaws.com",
        SourceAccount=ctx.account,
    )

    ev_name = ("sim2real_eval_" + ctx.unique_name("").replace("-", "_"))[:48]
    created = control.create_evaluator(
        evaluatorName=ev_name,
        level="SESSION",
        evaluatorConfig={"codeBased": {"lambdaConfig": {"lambdaArn": fn_arn, "lambdaTimeoutInSeconds": 30}}},
        tags={"sim2real": CHECK},
    )
    evaluator_id = created["evaluatorId"]
    ctx.on_cleanup(
        _teardown(lambda: control.delete_evaluator(evaluatorId=evaluator_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(re.escape(ev_name) + r"-[a-zA-Z0-9]{10}", evaluator_id), (
        f"CreateEvaluator returned an evaluator id of length {len(evaluator_id)} that is not the "
        f"evaluator name {ev_name!r} followed by a hyphen and a 10-character alphanumeric suffix"
    )
    arn_shape = r"arn:aws[a-zA-Z-]*:bedrock-agentcore:" + re.escape(ctx.region) + ":" + re.escape(ctx.account)
    assert re.fullmatch(arn_shape + r":evaluator/" + re.escape(evaluator_id), created["evaluatorArn"]), (
        "CreateEvaluator returned an evaluator ARN that is not a bedrock-agentcore evaluator ARN in "
        "this Region and account ending in evaluator/<the returned evaluator id>"
    )
    status = _wait(
        ctx,
        lambda: control.get_evaluator(evaluatorId=evaluator_id)["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"),
        want="evaluator ACTIVE",
        cap_s=120,
    )
    assert status == "ACTIVE", f"evaluator settled at {status!r}, expected 'ACTIVE'"

    nonce = ctx.unique_name("").replace("-", "")
    sessions = [ctx.unique_name("s-") for _ in range(3)]
    ok = _evaluate(data, evaluator_id, [_span(sessions[0], "success", nonce, 1)])
    assert (ok.get("label"), ok.get("value")) == (f"LBL_{nonce}", 0.375), (
        f"the success answer became label/value {ok.get('label')!r}/{ok.get('value')!r}, expected "
        f"{'LBL_' + nonce!r}/0.375: {ok!r}"
    )
    assert ok.get("explanation") == f"level=SESSION spans=1 name={ev_name}", (
        f"the success answer's explanation became {ok.get('explanation')!r}"
    )
    assert "errorCode" not in ok, f"a success answer carried errorCode {ok.get('errorCode')!r}"

    err = _evaluate(data, evaluator_id, [_span(sessions[1], "error", nonce, 2)])
    assert (err.get("errorCode"), err.get("errorMessage")) == ("PROBE_REFUSED", f"refused {nonce}"), (
        f"the error answer became errorCode/errorMessage {err.get('errorCode')!r}/"
        f"{err.get('errorMessage')!r}: {err!r}"
    )
    assert "label" not in err and "value" not in err, f"an error answer carried a score: {err!r}"

    # An answer in neither documented format is not taken as a score: the result is an error.
    neither = _evaluate(data, evaluator_id, [_span(sessions[2], "neither", nonce, 3)])
    assert neither.get("errorCode") == "InvalidLambdaResponse", (
        f"an answer in neither format gave errorCode {neither.get('errorCode')!r}, expected "
        f"'InvalidLambdaResponse': {neither!r}"
    )
    assert "label" not in neither and "value" not in neither, (
        f"an answer in neither format was still scored: {neither!r}"
    )

    for got, session in zip((ok, err, neither), sessions):
        assert got["evaluatorId"] == evaluator_id, f"a result names evaluator {got['evaluatorId']!r}"
        seen = got["context"]["spanContext"]["sessionId"]
        assert seen == session, f"a result is for session {seen!r}, expected the evaluated {session!r}"

    # Deleted here, and waited out, so the function it invokes outlives it.
    _gone(lambda: control.get_evaluator(evaluatorId=evaluator_id),
          lambda: control.delete_evaluator(evaluatorId=evaluator_id))

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
