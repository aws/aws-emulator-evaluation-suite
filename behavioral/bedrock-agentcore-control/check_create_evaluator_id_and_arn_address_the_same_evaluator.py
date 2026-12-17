"""create-evaluator-id-and-arn-address-the-same-evaluator."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-evaluator-id-and-arn-address-the-same-evaluator"
GROUP = "identity"
SERVICES = ["bedrock-agentcore-control"]

_SCORER = "def handler(event, context):\n    return {'value': 1.0, 'label': 'pass'}\n"


def _evaluator_name(ctx) -> str:
    """A unique name within the 48 letters, digits and underscores an evaluator name allows."""
    raw = ctx.unique_name("sim2real-evid-")
    return "".join(c if c.isalnum() else "_" for c in raw)[:48]


def _ignore_missing(undo, *codes: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _scorer_role(ctx, iam) -> str:
    """A role Lambda may assume, allowed only to write its own logs."""
    name = ctx.unique_name("sim2real-evid-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    logs_only = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                       "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="own-logs", PolicyDocument=json.dumps(logs_only))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-logs"), "NoSuchEntity"))
    return arn


def _scorer_function(ctx, lam, role_arn: str) -> str:
    """A scoring function; a new role can take a few seconds before Lambda accepts it."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _SCORER)
    name = ctx.unique_name("sim2real-evid-fn-")[:64]
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_ignore_missing(
        lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _evaluators(control) -> dict:
    """Every evaluator summary by evaluatorId, across all pages."""
    found, token = {}, None
    while True:
        kwargs = {"maxResults": 50}
        if token:
            kwargs["nextToken"] = token
        page = control.list_evaluators(**kwargs)
        found.update({e["evaluatorId"]: e for e in page["evaluators"]})
        token = page.get("nextToken")
        if not token:
            return found


def _until(read, done, what: str, budget_s: float = 120.0):
    """Read until ``done(answer)`` holds; raise naming the last answer when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last answer {answer!r}")
        time.sleep(2.0)


def _status_or_gone(control, evaluator_id: str) -> str:
    try:
        return control.get_evaluator(evaluatorId=evaluator_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _delete_evaluator(control, evaluator_id: str) -> None:
    """Delete the evaluator and wait until it reads as gone, before its function is deleted."""
    try:
        control.delete_evaluator(evaluatorId=evaluator_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _status_or_gone(control, evaluator_id), lambda s: s == "GONE",
           f"evaluator {evaluator_id!r} leaving after its delete")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateEvaluator returns an evaluatorId of the name plus a 10-character suffix and an
    evaluatorArn ending in evaluator/<evaluatorId>; Get and List answer the same pair.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_CreateEvaluator.html
    """
    control = ctx.client("bedrock-agentcore-control")
    role_arn = _scorer_role(ctx, ctx.client("iam"))
    function_arn = _scorer_function(ctx, ctx.client("lambda"), role_arn)
    name = _evaluator_name(ctx)

    created = control.create_evaluator(
        evaluatorName=name,
        evaluatorConfig={"codeBased": {"lambdaConfig": {"lambdaArn": function_arn,
                                                        "lambdaTimeoutInSeconds": 30}}},
        level="TRACE",
        tags={"sim2real": CHECK},
    )
    evaluator_id = created["evaluatorId"]
    ctx.on_cleanup(lambda eid=evaluator_id: _delete_evaluator(control, eid))
    evaluator_arn = created["evaluatorArn"]

    assert re.fullmatch(rf"{re.escape(name)}-[a-zA-Z0-9]{{10}}", evaluator_id), (
        f"evaluatorId {evaluator_id!r} is not the name {name!r} plus a 10-character suffix"
    )
    expected_arn = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:evaluator/{evaluator_id}"
    assert evaluator_arn == expected_arn, (
        f"evaluatorArn ends {evaluator_arn.rsplit(':', 1)[-1]!r}; expected a bedrock-agentcore "
        f"ARN in this region and account ending evaluator/<evaluatorId>"
    )

    ready = _until(
        lambda: control.get_evaluator(evaluatorId=evaluator_id),
        lambda r: r["status"] in ("ACTIVE", "CREATE_FAILED"),
        f"evaluator {evaluator_id!r} leaving CREATING",
    )
    assert ready["status"] == "ACTIVE", f"evaluator ended {ready['status']!r}"
    assert (ready["evaluatorId"], ready["evaluatorArn"], ready["evaluatorName"]) == (
        evaluator_id, evaluator_arn, name
    ), f"GetEvaluator by the created id answered {ready!r}"
    wired = ready["evaluatorConfig"]["codeBased"]["lambdaConfig"]["lambdaArn"]
    assert wired == function_arn, "GetEvaluator answered a different scoring function ARN"

    listed = _until(lambda: _evaluators(control), lambda e: evaluator_id in e,
                    "the evaluator appearing in ListEvaluators")
    row = listed[evaluator_id]
    assert (row["evaluatorArn"], row["evaluatorName"]) == (evaluator_arn, name), (
        f"ListEvaluators summary for the created id was {row!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
