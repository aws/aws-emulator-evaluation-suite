"""get-durable-execution-under-a-non-durable-function-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-durable-execution-under-a-non-durable-function-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_DURABLE_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def lambda_handler(event, context: DurableContext):
    return {"echo": event.get("word")}
'''

_PLAIN_SOURCE = '''
def lambda_handler(event, context):
    return {"echo": event.get("word")}
'''

_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")


def _managed_document(ctx) -> str:
    """The statements of the AWS-managed AWSLambdaBasicDurableExecutionRolePolicy policy, as an inline policy."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents",
                    "lambda:CheckpointDurableExecution",
                    "lambda:GetDurableExecutionState"
                ],
                "Resource": "*"
            }
        ]
    })


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", source)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_groups(logs, names: tuple, *, reads: int = 8, interval_s: float = 3.0,
                     budget_s: float = 45.0) -> None:
    """Delete every log group in ``names`` until ``reads`` consecutive reads find none of them.

    Lambda delivers a finished invocation's log stream several seconds late, recreating the group.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        present = [n for n in names
                   if any(g["logGroupName"] == n
                          for g in logs.describe_log_groups(logGroupNamePrefix=n)["logGroups"])]
        if present:
            absent = 0
            for name in present:
                try:
                    logs.delete_log_group(logGroupName=name)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log groups {present!r} still present after {budget_s}s; {absent} clean reads"
                )
            time.sleep(interval_s)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the read to be refused, but it answered {result!r}")


def _poll(read, done, *, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; a not-found read counts as not yet."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            last = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            last = None
        if last is not None and done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {last!r}")
        time.sleep(2)


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-gdx-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    managed = "AWSLambdaBasicDurableExecutionRolePolicy"
    iam.put_role_policy(RoleName=name, PolicyName=managed,
                        PolicyDocument=_managed_document(ctx))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=managed),
                             "NoSuchEntity"))
    return arn


def _create(ctx, name: str, role_arn: str, source: str, durable: bool) -> None:
    lam = ctx.client("lambda")
    extra = {"DurableConfig": {"ExecutionTimeout": 300, "RetentionPeriodInDays": 1}} if durable else {}
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="main.lambda_handler",
                Code={"ZipFile": _zip(source)}, Timeout=30, MemorySize=128,
                Tags={"sim2real": CHECK}, **extra,
            )
            break
        except ClientError as exc:
            # A freshly created role is not assumable by Lambda until IAM propagates it.
            waiting = "cannot be assumed" in exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or not waiting:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    config = _poll(lambda: lam.get_function_configuration(FunctionName=name),
                   lambda c: c["State"] != "Pending", budget_s=120, what=f"{name} leaving Pending")
    assert config["State"] == "Active", f"{name} settled in {config['State']!r}, expected 'Active'"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetDurableExecution reads an execution of a durable function, and refuses the same ARN form
    when it names a function created without a durable configuration.
    """
    lam = ctx.client("lambda")
    role_arn = _role(ctx)
    durable = ctx.unique_name("sim2real-gdx-durable-")
    plain = ctx.unique_name("sim2real-gdx-plain-")
    log_groups = (f"/aws/lambda/{durable}", f"/aws/lambda/{plain}")
    # Registered before any function exists, so LIFO runs it after every function delete.
    ctx.on_cleanup(lambda: _reap_log_groups(ctx.client("logs"), log_groups))
    _create(ctx, durable, role_arn, _DURABLE_SOURCE, durable=True)
    _create(ctx, plain, role_arn, _PLAIN_SOURCE, durable=False)

    run_name = ctx.unique_name("exec-")
    lam.invoke(FunctionName=durable, Qualifier="$LATEST", InvocationType="Event",
               Payload=json.dumps({"word": "kept"}).encode(), DurableExecutionName=run_name)
    listed = _poll(
        lambda: lam.list_durable_executions_by_function(
            FunctionName=durable, DurableExecutionName=run_name)["DurableExecutions"],
        lambda runs: len(runs) == 1, budget_s=60, what="the execution being listed")
    arn = listed[0]["DurableExecutionArn"]
    done = _poll(lambda: lam.get_durable_execution(DurableExecutionArn=arn),
                 lambda e: e["Status"] in _TERMINAL, budget_s=120, what="a terminal status")
    assert done["Status"] == "SUCCEEDED", f"the durable execution ended {done['Status']!r}"
    assert json.loads(done["Result"]) == {"echo": "kept"}, f"result was {done.get('Result')!r}"

    durable_prefix = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{durable}:"
    assert arn.startswith(durable_prefix), "the execution ARN does not sit under the durable function"
    tail = arn[len(durable_prefix):]
    plain_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{plain}:{tail}"
    plain_answer = json.loads(lam.invoke(FunctionName=plain, Payload=b'{"word": "plain"}')["Payload"].read())
    assert plain_answer == {"echo": "plain"}, f"the non-durable function answered {plain_answer!r}"

    missing = ("ResourceNotFoundException", "Durable Execution does not exist")
    got = _refusal(lambda: lam.get_durable_execution(DurableExecutionArn=plain_arn))
    assert got == missing, f"GetDurableExecution under the non-durable function answered {got!r}"
    got = _refusal(lambda: lam.get_durable_execution_history(DurableExecutionArn=plain_arn))
    assert got == missing, f"GetDurableExecutionHistory under the non-durable function answered {got!r}"

    again = lam.get_durable_execution(DurableExecutionArn=arn)
    assert again["Status"] == "SUCCEEDED" and again["DurableExecutionName"] == run_name, (
        f"the durable execution read back as {again['Status']!r} named by its own name: "
        f"{again['DurableExecutionName'] == run_name}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
