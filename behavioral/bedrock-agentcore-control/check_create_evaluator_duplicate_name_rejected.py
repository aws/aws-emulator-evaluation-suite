"""create-evaluator-duplicate-name-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-evaluator-duplicate-name-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_CUSTOM_EVALUATOR_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")
_HANDLER = "def handler(event, context):\n    return {'label': 'pass', 'value': 1.0}\n"


def _gone_ok(undo, *codes):
    """A cleanup that tolerates only the given not-found codes."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _function(ctx, iam, awslambda, name):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("grader.py", _HANDLER)
    for attempt in range(10):
        try:
            arn = awslambda.create_function(
                FunctionName=name, Runtime="python3.13", Role=role, Handler="grader.handler",
                Code={"ZipFile": blob.getvalue()}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # a role created moments ago may not be assumable by Lambda yet
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 15.0))
    ctx.on_cleanup(_gone_ok(lambda: awslambda.delete_function(FunctionName=name),
                            "ResourceNotFoundException"))
    awslambda.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _wait_active(control, evaluator_id):
    deadline = time.monotonic() + 120
    while True:
        got = control.get_evaluator(evaluatorId=evaluator_id)
        if got["status"] != "CREATING" or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _drop_evaluator(control, evaluator_id):
    def go():
        try:
            control.delete_evaluator(evaluatorId=evaluator_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            try:
                control.get_evaluator(evaluatorId=evaluator_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError("the evaluator was still readable 120 s after its delete")

    return go


def _ids_named(control, name):
    ids, token = [], None
    for _ in range(30):
        page = control.list_evaluators(**({"nextToken": token} if token else {}))
        ids += [e["evaluatorId"] for e in page.get("evaluators", []) if e.get("evaluatorName") == name]
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListEvaluators did not finish within 30 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEvaluator refuses a second code-based evaluator under a name already in use, leaving one
    evaluator by that name; once the first is deleted, the same request succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_CreateEvaluator.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    stem = ctx.unique_name("sim2real-evdup-")
    lambda_arn = _function(ctx, iam, awslambda, stem)
    name = "".join(c if c.isalnum() else "_" for c in stem)[:44]
    config = {"codeBased": {"lambdaConfig": {"lambdaArn": lambda_arn, "lambdaTimeoutInSeconds": 30}}}

    first_id = control.create_evaluator(
        evaluatorName=name, level="SESSION", evaluatorConfig=config, tags={"sim2real": CHECK},
    )["evaluatorId"]
    ctx.on_cleanup(_drop_evaluator(control, first_id))
    assert _CUSTOM_EVALUATOR_ID.match(first_id), (
        f"CreateEvaluator returned a {len(first_id)}-character evaluatorId outside the custom id pattern"
    )
    first = _wait_active(control, first_id)
    assert first["status"] == "ACTIVE", f"the first evaluator settled at {first['status']!r}"
    assert first["level"] == "SESSION", f"the first evaluator reports level {first['level']!r}"
    held = first["evaluatorConfig"]["codeBased"]["lambdaConfig"]["lambdaArn"]
    assert held == lambda_arn, "GetEvaluator names a different Lambda function than the request"

    retry = {"evaluatorName": name, "level": "TRACE", "evaluatorConfig": config,
             "tags": {"sim2real": CHECK}}
    try:
        twin = control.create_evaluator(**retry)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(_drop_evaluator(control, twin["evaluatorId"]))
        raise AssertionError("CreateEvaluator accepted a second evaluator under a name in use")
    assert refused == ("ConflictException", "Evaluator with same name already exist"), f"the duplicate name answered {refused!r}"
    assert _ids_named(control, name) == [first_id], (
        f"after the refusal ListEvaluators shows {len(_ids_named(control, name))} evaluator(s) "
        f"named {name!r}, expected only the first"
    )

    _drop_evaluator(control, first_id)()
    second_id = control.create_evaluator(**retry)["evaluatorId"]
    ctx.on_cleanup(_drop_evaluator(control, second_id))
    assert _CUSTOM_EVALUATOR_ID.match(second_id), (
        f"the reused-name CreateEvaluator returned a {len(second_id)}-character evaluatorId "
        "outside the custom id pattern"
    )
    second = _wait_active(control, second_id)
    assert second["status"] == "ACTIVE", f"the reused-name evaluator settled at {second['status']!r}"
    assert second_id != first_id, "the reused name returned the deleted evaluator's id"
    assert second["level"] == "TRACE", f"the reused-name evaluator reports level {second['level']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
