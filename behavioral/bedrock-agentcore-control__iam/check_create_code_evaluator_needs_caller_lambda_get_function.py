"""create-code-evaluator-needs-caller-lambda-get-function."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-code-evaluator-needs-caller-lambda-get-function"
GROUP = "authorization"
SERVICES = ["bedrock-agentcore-control", "iam"]

_SESSION = "sim2real-evaluator-author"
_AGENTCORE_ACTIONS = [
    "bedrock-agentcore:CreateEvaluator",
    "bedrock-agentcore:GetEvaluator",
    "bedrock-agentcore:ListEvaluators",
    "bedrock-agentcore:TagResource",
]
_CUSTOM_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A code-based CreateEvaluator is refused for a caller that may not read the named function,
    registers nothing, and the identical request succeeds once lambda:GetFunction is granted.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-based-evaluators.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/ondemand-evaluations-prereqs.html
    """
    iam = ctx.client("iam")
    fns = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    stem = ctx.unique_name("sim2real-evalauth-")
    suffix = stem.rsplit("-", 1)[-1]

    fn_role = f"{stem}-fn"
    fn_role_arn = _new_role(ctx, iam, fn_role, {"Service": "lambda.amazonaws.com"})
    fn_arn = _new_function(ctx, fns, f"{stem}-judge", fn_role_arn)

    caller_role = f"{stem}-caller"
    caller_arn = _new_role(ctx, iam, caller_role, {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    _put_grant(ctx, iam, caller_role, [{
        "Effect": "Allow", "Action": _AGENTCORE_ACTIONS, "Resource": "*",
    }])
    caller = _client_as(ctx, caller_arn, "bedrock-agentcore-control")

    request = {
        "evaluatorName": f"sim2real_codeJudge_{suffix}",
        "level": "TRACE",
        "evaluatorConfig": {"codeBased": {"lambdaConfig": {"lambdaArn": fn_arn}}},
        "tags": {"sim2real": CHECK},
    }
    # The caller's own grant may still be propagating: retry only until AgentCore itself answers.
    refused = _first_refusal(
        ctx, control,
        lambda: caller.create_evaluator(**request),
        skip="is not authorized to perform: bedrock-agentcore:",
    )
    code, message = refused
    assert code == "ValidationException", (
        f"CreateEvaluator by a caller without lambda:GetFunction answered code {code!r}"
    )
    assert (
        message.startswith("Access denied for Lambda function '")
        and message.endswith("'")
        and fn_arn in message
    ), f"the refusal for the unreadable function says {message!r}"
    assert request["evaluatorName"] not in _evaluator_names(control), (
        f"the refused request still registered an evaluator named {request['evaluatorName']!r}"
    )

    _put_grant(ctx, iam, caller_role, [
        {"Effect": "Allow", "Action": _AGENTCORE_ACTIONS, "Resource": "*"},
        {"Effect": "Allow", "Action": "lambda:GetFunction", "Resource": fn_arn},
    ])
    created = _accepted_after_grant(
        ctx, control, lambda: caller.create_evaluator(**request), lifted=refused
    )
    evaluator_id = created["evaluatorId"]
    assert _CUSTOM_ID.fullmatch(evaluator_id), (
        f"CreateEvaluator returned a {len(evaluator_id)}-character evaluatorId "
        "outside the documented custom evaluator pattern"
    )
    assert created["evaluatorArn"] == (
        f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:evaluator/{evaluator_id}"
    ), "CreateEvaluator returned an evaluatorArn that is not this Region's ARN of its evaluatorId"

    got = _settled(ctx, control, evaluator_id)
    assert got["status"] == "ACTIVE", (
        f"the evaluator registered after the grant settled at {got['status']!r}"
    )
    assert got["evaluatorArn"] == created["evaluatorArn"], (
        f"GetEvaluator names {got['evaluatorArn']!r}, CreateEvaluator returned "
        f"{created['evaluatorArn']!r}"
    )
    assert got["evaluatorConfig"]["codeBased"]["lambdaConfig"]["lambdaArn"] == fn_arn, (
        f"the evaluator's function is {got['evaluatorConfig']!r}, expected the granted one"
    )
    assert (got["evaluatorName"], got["level"]) == (request["evaluatorName"], "TRACE"), (
        f"GetEvaluator answered name and level {(got['evaluatorName'], got['level'])!r}"
    )


def _new_role(ctx, iam, name, principal):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _put_grant(ctx, iam, role, statements):
    iam.put_role_policy(
        RoleName=role, PolicyName="evaluator-author",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="evaluator-author"),
        "NoSuchEntity",
    ))


def _client_as(ctx, role_arn, service):
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            break
        except ClientError as exc:
            # A role minted moments ago is not assumable until its trust policy propagates.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    return ctx.client(service, creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _new_function(ctx, fns, name, role_arn):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("judge.py", "def handler(event, context):\n    return {'label': 'ok'}\n")
    for attempt in range(10):
        try:
            arn = fns.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="judge.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=5, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(
        lambda: fns.delete_function(FunctionName=name), "ResourceNotFoundException"
    ))
    fns.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _first_refusal(ctx, control, call, skip):
    """``(code, message)`` of the first refusal not naming ``skip``; an acceptance raises."""
    for attempt in range(10):
        try:
            result = call()
        except ClientError as exc:
            err = exc.response["Error"]
            if skip in err.get("Message", "") and attempt < 9:
                time.sleep(min(2 ** attempt, 10))
                continue
            return err["Code"], err.get("Message", "")
        ctx.on_cleanup(lambda eid=result["evaluatorId"]: _delete_evaluator(control, eid))
        raise AssertionError(f"expected a refusal, but CreateEvaluator succeeded: {result!r}")
    raise AssertionError("unreachable")


def _accepted_after_grant(ctx, control, call, lifted):
    for attempt in range(10):
        try:
            result = call()
        except ClientError as exc:
            # The new grant propagates eventually; only the refusal it lifts is retried.
            err = exc.response["Error"]
            if (err["Code"], err.get("Message", "")) != lifted or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(lambda eid=result["evaluatorId"]: _delete_evaluator(control, eid))
        return result
    raise AssertionError("unreachable")


def _settled(ctx, control, evaluator_id):
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60.0)))
    while True:
        got = control.get_evaluator(evaluatorId=evaluator_id)
        if got["status"] != "CREATING" or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _evaluator_names(control):
    names, token = set(), None
    for _ in range(50):
        page = control.list_evaluators(**({"nextToken": token} if token else {}))
        names.update(e.get("evaluatorName") for e in page.get("evaluators", []))
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError("ListEvaluators kept paging past 50 pages")


def _delete_evaluator(control, evaluator_id):
    try:
        control.delete_evaluator(evaluatorId=evaluator_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 45
    while True:
        try:
            status = control.get_evaluator(evaluatorId=evaluator_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluator still {status!r} 45 s after DeleteEvaluator")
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
