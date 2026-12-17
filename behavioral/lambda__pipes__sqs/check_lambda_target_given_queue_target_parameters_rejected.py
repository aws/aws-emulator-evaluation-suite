"""lambda-target-given-queue-target-parameters-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-target-given-queue-target-parameters-rejected"
GROUP = "validation"
SERVICES = ["lambda", "pipes", "sqs"]

_T = {"sim2real": "pipes-lambda-params"}
_SOURCE = "def handler(event, context):\n    return {'records': len(event)}\n"
# The refusal names the parameter block that does not belong to the target's service.
_EXPECTED_MESSAGE = json.dumps(
    {"ValidationErrorFields": [{"Name": "SqsQueueParameters", "Message": "Invalid target parameter provided for target."}]},
    separators=(",", ":"),
)


def _undo(fn, *codes: str):
    """Teardown in which only the listed not-found codes are taken as already deleted."""

    def inner() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return inner


def _refused(fn):
    """``(code, message)`` of the refused call; an accepted call raises with what it returned."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _settle(fn, what: str, limit_s: float):
    end = time.monotonic() + limit_s
    while True:
        v = fn()
        if v:
            return v
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not reached within {limit_s:.0f}s")
        time.sleep(2)


def _purge_log_group(logs, name: str) -> None:
    """Delete the function's log group until three consecutive reads find none."""
    end = time.monotonic() + 15
    quiet = 0
    while quiet < 3:
        if any(g["logGroupName"] == name for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < 3:
            if time.monotonic() > end:
                raise AssertionError(f"log group {name} still reappearing after 15s")
            time.sleep(2)


def _no_such_pipes(pipes, names: list) -> None:
    """Teardown: after the deletes, wait at most 40 s for every name to answer NotFoundException."""
    end = time.monotonic() + 40
    for name in names:
        while True:
            try:
                pipes.describe_pipe(Name=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NotFoundException":
                    break
                raise
            if time.monotonic() > end:
                raise AssertionError(f"pipe {name} outlived 40s of teardown")
            time.sleep(2)


def _make_role(iam, ctx, principal: str, statements: list) -> str:
    name = ctx.unique_name("sim2real-xsvc-lp-role-")
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": k, "Value": v} for k, v in _T.items()])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grants",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_undo(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="grants"), "NoSuchEntity"))
    return arn


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePipe naming a Lambda function target but carrying SQS queue target parameters is refused
    with ValidationException and no pipe exists; the same pipe with Lambda parameters is created
    and settles STOPPED.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-event-target.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    pipes = ctx.client("pipes")

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-lp-src-"), tags=_T)["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(url.rsplit('/', 1)[1])}",
                        queue_arn), f"queue ARN shape: {queue_arn!r}"
    partition = queue_arn.split(":")[1]

    fn = ctx.unique_name("sim2real-xsvc-lp-fn-")
    fn_role = _make_role(iam, ctx, "lambda.amazonaws.com", [{
        "Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}:*"}])
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("index.py", _SOURCE)
    ctx.on_cleanup(lambda: _purge_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(FunctionName=fn, Runtime="python3.12", Role=fn_role,
                                         Handler="index.handler", Code={"ZipFile": archive.getvalue()},
                                         Tags=_T)["FunctionArn"]
            break
        except ClientError as exc:
            # The execution role is refused until IAM has propagated it to Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(fn)}",
                        fn_arn), f"function ARN shape: {fn_arn!r}"
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pipe_role = _make_role(iam, ctx, "pipes.amazonaws.com", [
        {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
         "Resource": queue_arn},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
    ])

    def ask(name, target_parameters):
        return {"Name": name, "RoleArn": pipe_role, "Source": queue_arn, "Target": fn_arn,
                "DesiredState": "STOPPED", "TargetParameters": target_parameters, "Tags": _T}

    control = ctx.unique_name("sim2real-xsvc-lp-ok-")
    rejected = ctx.unique_name("sim2real-xsvc-lp-bad-")
    ctx.on_cleanup(lambda: _no_such_pipes(pipes, [control, rejected]))
    ctx.on_cleanup(_undo(lambda: pipes.delete_pipe(Name=control), "NotFoundException"))
    for attempt in range(10):
        try:
            pipes.create_pipe(**ask(control, {"LambdaFunctionParameters": {"InvocationType": "REQUEST_RESPONSE"}}))
            break
        except ClientError as exc:
            # The pipes service cannot assume a role IAM has not propagated yet.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))

    def stopped():
        st = pipes.describe_pipe(Name=control)["CurrentState"]
        assert st not in ("CREATE_FAILED", "START_FAILED"), f"control pipe ended {st!r}"
        return st == "STOPPED"

    _settle(stopped, "the control pipe settling STOPPED", 300)

    ctx.on_cleanup(_undo(lambda: pipes.delete_pipe(Name=rejected), "NotFoundException"))
    got = _refused(lambda: pipes.create_pipe(**ask(rejected, {"SqsQueueParameters": {"MessageGroupId": "g1"}})))
    assert got == ("ValidationException", _EXPECTED_MESSAGE), f"refusal was {got!r}"

    code, _ = _refused(lambda: pipes.describe_pipe(Name=rejected))
    assert code == "NotFoundException", f"DescribePipe of the refused name answered {code!r}"
    listed = {p["Name"] for page in pipes.get_paginator("list_pipes").paginate(NamePrefix="sim2real-xsvc-lp-")
              for p in page["Pipes"]}
    assert control in listed and rejected not in listed, (
        f"ListPipes lists control={control in listed} refused={rejected in listed}; only the control should list"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
