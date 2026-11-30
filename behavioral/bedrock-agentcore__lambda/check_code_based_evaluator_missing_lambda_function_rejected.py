"""code-based-evaluator-missing-lambda-function-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-based-evaluator-missing-lambda-function-rejected"
GROUP = "evaluations"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"

_SOURCE = '''
def handler(event, context):
    return {"label": "PASS", "value": 1.0}
'''


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateEvaluator refuses a code-based evaluator whose Lambda function does not exist and
    creates nothing, while the same request naming a live function in the account succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    account = ctx.client("sts").get_caller_identity()["Account"]
    stem = ctx.unique_name("sim2real-xsvc-cevalneg-")
    tag = stem.rsplit("-", 1)[-1]

    role_arn = _make_role(ctx, iam, f"{stem}-fn", account)
    live_arn = _make_function(ctx, awslambda, f"{stem}-fn", role_arn)
    missing_name = f"{stem}-absent"
    missing_arn = f"arn:aws:lambda:{ctx.region}:{account}:function:{missing_name}"
    gone = _error(lambda: awslambda.get_function(FunctionName=missing_name))
    assert gone[0] == "ResourceNotFoundException", (
        f"the absent function unexpectedly answered GetFunction with {gone!r}"
    )

    refused_name = f"absentFn_{tag}"
    refused = _error(lambda: control.create_evaluator(
        evaluatorName=refused_name, level="TRACE",
        evaluatorConfig={"codeBased": {"lambdaConfig": {"lambdaArn": missing_arn}}},
        tags={"sim2real": CHECK},
    ), ctx=ctx, control=control)
    assert refused == ("ValidationException", (
        f"Lambda function '{missing_arn}' does not exist. Verify the ARN and try again."
    )), (
        f"CreateEvaluator naming a missing function answered {refused!r}"
    )
    names = _evaluator_names(control)
    assert refused_name not in names, (
        f"the refused CreateEvaluator still left an evaluator named {refused_name!r}"
    )

    live_name = f"liveFn_{tag}"
    evaluator_id = control.create_evaluator(
        evaluatorName=live_name, level="TRACE",
        evaluatorConfig={"codeBased": {"lambdaConfig": {"lambdaArn": live_arn}}},
        tags={"sim2real": CHECK},
    )["evaluatorId"]
    ctx.on_cleanup(lambda eid=evaluator_id: _delete_evaluator(control, eid))
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        got = control.get_evaluator(evaluatorId=evaluator_id)
        if got["status"] == "ACTIVE":
            break
        assert got["status"] not in ("CREATE_FAILED", "UPDATE_FAILED"), (
            f"the evaluator naming a live function settled at {got['status']!r}"
        )
        assert time.monotonic() < deadline, f"evaluator still {got['status']!r}"
        time.sleep(2)
    config = got["evaluatorConfig"]["codeBased"]["lambdaConfig"]
    assert config["lambdaArn"] == live_arn, (
        f"the created evaluator names function {config['lambdaArn']!r}, expected the live one"
    )


def _error(fn, ctx=None, control=None):
    """``(code, message)`` of the refusal ``fn`` raises; an accepted call raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    if ctx is not None and isinstance(result, dict) and result.get("evaluatorId"):
        ctx.on_cleanup(lambda eid=result["evaluatorId"]: _delete_evaluator(control, eid))
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _evaluator_names(control):
    names, token = set(), None
    for _ in range(30):
        page = control.list_evaluators(**({"nextToken": token} if token else {}))
        names.update(e.get("evaluatorName") for e in page.get("evaluators", []))
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError("ListEvaluators did not finish paging within 30 pages")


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
        zf.writestr("index.py", _SOURCE)
    created = None
    for attempt in range(10):
        try:
            created = awslambda.create_function(
                FunctionName=name, Runtime=_RUNTIME, Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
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
