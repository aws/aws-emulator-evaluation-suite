"""code-based-evaluator-lambda-result-becomes-evaluation-result."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-based-evaluator-lambda-result-becomes-evaluation-result"
GROUP = "code-based-evaluators"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"

# Every returned field is derived from the payload, so only a real invocation can produce it.
_SCORER_SOURCE = """
import json

def handler(event, context):
    spans = (event.get("evaluationInput") or {}).get("sessionSpans") or []
    marker = None
    for span in spans:
        marker = marker or (span.get("attributes") or {}).get("check.marker")
    traces = (event.get("evaluationTarget") or {}).get("traceIds") or []
    return {
        "label": "MARKED" if marker else "UNMARKED",
        "value": len(spans) / 4,
        "explanation": "|".join(
            [str(event.get("schemaVersion")), str(event.get("evaluationLevel")),
             str(event.get("evaluatorName")), ",".join(traces), str(marker)]
        ),
    }
"""


def _budget(ctx, want_s: float, floor_s: float = 20.0) -> float:
    """A wait no longer than the runner allows, never below the floor."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(floor_s, min(want_s, left - 60.0))


def _poll(probe, done, *, budget_s, every_s=2.0, what):
    """Read until ``done`` holds; raise naming the last value when the budget runs out."""
    end = time.monotonic() + budget_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last {last!r}")
        time.sleep(every_s)


def _gone(undo, *codes):
    """A cleanup whose failure raises unless the error is the resource's own not-found."""

    def run_it():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _scorer(ctx, iam, lam) -> tuple[str, str]:
    """A function with a policy-less execution role, so it writes no log group."""
    role = ctx.unique_name("sim2real-xsvc-eval-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
             "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", _SCORER_SOURCE)
    name = ctx.unique_name("sim2real-xsvc-eval-fn-")[:64]
    arn = None
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime=_RUNTIME, Role=role_arn, Handler="fn.handler",
                Code={"ZipFile": raw.getvalue()}, Timeout=15, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A fresh execution role is not assumable at once; nothing else is retried.
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2**attempt, 10))
    assert arn, f"CreateFunction never accepted the new execution role for {name!r}"
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    state = _poll(
        lambda: lam.get_function_configuration(FunctionName=name)["State"],
        lambda s: s in ("Active", "Failed"),
        budget_s=_budget(ctx, 120.0),
        what=f"function {name} leaving Pending",
    )
    assert state == "Active", f"function {name} reached State {state!r}, expected 'Active'"
    return name, arn


def _delete_evaluator(control, evaluator_id: str, budget_s: float) -> None:
    """Delete the evaluator and wait until its read answers not-found."""
    try:
        control.delete_evaluator(evaluatorId=evaluator_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    end = time.monotonic() + budget_s
    while True:
        try:
            status = control.get_evaluator(evaluatorId=evaluator_id).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"evaluator {evaluator_id} still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Evaluate on a code-based evaluator invokes its Lambda with the spans and target, and
    returns the label, value and explanation the function computed as the evaluation result.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    _, fn_arn = _scorer(ctx, iam, lam)

    evaluator_name = ("sim2real_" + ctx.unique_name("").replace("-", "_"))[:48]
    made = control.create_evaluator(
        evaluatorName=evaluator_name,
        level="TRACE",
        evaluatorConfig={"codeBased": {"lambdaConfig": {"lambdaArn": fn_arn,
                                                        "lambdaTimeoutInSeconds": 30}}},
        tags={"sim2real": CHECK},
    )
    evaluator_id = made["evaluatorId"]
    ctx.on_cleanup(lambda: _delete_evaluator(control, evaluator_id, _budget(ctx, 120.0)))
    status = _poll(
        lambda: control.get_evaluator(evaluatorId=evaluator_id).get("status"),
        lambda s: s not in ("CREATING", "UPDATING"),
        budget_s=_budget(ctx, 120.0),
        what=f"evaluator {evaluator_id} leaving CREATING",
    )
    assert status == "ACTIVE", f"evaluator {evaluator_id} reached {status!r}, expected 'ACTIVE'"

    marker = ctx.unique_name("m")
    trace_id = "5f0c2a9e7b3d41c8a6e1f4b2d9c07e31"
    session_id = ctx.unique_name("sim2real-session-")
    start = int(time.time() * 1_000_000_000)
    spans = [
        {
            "traceId": trace_id,
            "spanId": span_id,
            "name": name,
            "kind": "INTERNAL",
            "startTimeUnixNano": start + offset,
            "endTimeUnixNano": start + offset + 500_000_000,
            "attributes": {"gen_ai.operation.name": op, "session.id": session_id,
                           "check.marker": marker},
            "status": {"code": "OK"},
            "scope": {"name": "strands-agents"},
        }
        for span_id, name, op, offset in (
            ("3c1e9a7b5d2f4e60", "invoke_agent ReportAgent", "invoke_agent", 0),
            ("8b4d2f6a1c3e5079", "chat", "chat", 100_000_000),
        )
    ]
    results = agentcore.evaluate(
        evaluatorId=evaluator_id,
        evaluationInput={"sessionSpans": spans},
        evaluationTarget={"traceIds": [trace_id]},
    )["evaluationResults"]
    assert len(results) == 1, f"expected one result for one trace, got {results!r}"
    got = results[0]
    assert "errorCode" not in got, f"the evaluation reported an error: {got!r}"
    assert got["evaluatorId"] == evaluator_id, (
        f"result names evaluator {got['evaluatorId']!r}, expected {evaluator_id!r}"
    )
    assert got.get("label") == "MARKED", f"label {got.get('label')!r}, expected 'MARKED'"
    assert got.get("value") == 0.5, f"value {got.get('value')!r}, expected 0.5 for two spans"
    expected = f"1.0|TRACE|{evaluator_name}|{trace_id}|{marker}"
    assert got.get("explanation") == expected, (
        f"explanation {got.get('explanation')!r}, expected the function's {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
