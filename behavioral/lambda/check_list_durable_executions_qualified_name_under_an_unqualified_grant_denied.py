"""list-durable-executions-qualified-name-under-an-unqualified-grant-denied."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-durable-executions-qualified-name-under-an-unqualified-grant-denied"
GROUP = "durable-authorization"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def handler(event, context: DurableContext):
    return {"seen": event.get("tag")}
'''

_ACTION = "lambda:ListDurableExecutionsByFunction"
_LISTER_POLICY = "list-durable-executions"
_SESSION = "sim2real-lister"

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_OPEN = ("RUNNING", "PAUSING", "PAUSED")


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 2, interval_s: float = 2.0,
                    budget_s: float = 10.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _until(probe, what: str, budget_s: float = 180.0, every_s: float = 2.0):
    """First truthy ``probe()`` result; raises naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s}s waiting for {what}")
        time.sleep(every_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _make_role(ctx, iam, fn: str) -> str:
    """An execution role with log writes plus checkpoint and state reads on ``fn`` only."""
    name = ctx.unique_name("sim2real-lscope-fnrole-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC), "NoSuchEntity"))
    scope = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:*"
    iam.put_role_policy(
        RoleName=name, PolicyName="durable-checkpoints",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
            "Resource": scope,
        }]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="durable-checkpoints"),
        "NoSuchEntity"))
    return arn


def _delete_function(lam, fn: str, wait_s: float = 40.0) -> None:
    """DeleteFunction, then wait until reads find it gone before its role is removed."""
    lam.delete_function(FunctionName=fn)
    deadline = time.monotonic() + wait_s
    while True:
        try:
            lam.get_function(FunctionName=fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function still readable {wait_s}s after its delete")
        time.sleep(2)


def _create_function(ctx, lam, fn: str, role_arn: str) -> None:
    """CreateFunction, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=30,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    "cannot be assumed" not in msg or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _delete_function(lam, fn), "ResourceNotFoundException"))
    _until(lambda: lam.get_function_configuration(FunctionName=fn)["State"] == "Active",
           "the function to become Active", 120)


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _grant(iam, role: str, resources: list) -> None:
    iam.put_role_policy(
        RoleName=role, PolicyName=_LISTER_POLICY,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": _ACTION, "Resource": resources}]}),
    )


def _lister_role(ctx, iam, fn_arn: str) -> tuple[str, str]:
    """(name, ARN) of a role this account may assume, allowed to list executions of the
    unqualified ARN only."""
    name = ctx.unique_name("sim2real-lscope-lister-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]})
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    _grant(iam, name, [fn_arn])
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_LISTER_POLICY), "NoSuchEntity"))
    return name, arn


def _assume(ctx, role_arn: str):
    """A Lambda client signed as the lister role, retried while the new trust policy propagates."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    creds = got["Credentials"]
    client = ctx.client("lambda", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    return client, got["AssumedRoleUser"]["Arn"]


def _names(page: dict) -> list:
    return [e["DurableExecutionName"] for e in page["DurableExecutions"]]


def _list_when_allowed(ctx, role_arn: str, request: dict, run_name: str) -> list:
    """List as a fresh lister session per attempt until IAM admits it and the run is listed."""
    last = None
    for attempt in range(10):
        scoped, _ = _assume(ctx, role_arn)
        try:
            last = _names(scoped.list_durable_executions_by_function(**request))
            if run_name in last:
                return last
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"execution {run_name!r} never listed; last page names {last!r}")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
      "plane:control")
def run(ctx) -> None:
    """A policy granting ListDurableExecutionsByFunction on the unqualified function ARN admits the
    bare name but denies the qualified name; adding the qualified ARN admits that same request.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-security.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-lscope-fn-")
    run_name = ctx.unique_name("run-")

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    role_arn = _make_role(ctx, iam, fn)
    _create_function(ctx, lam, fn, role_arn)
    fn_arn = lam.get_function_configuration(FunctionName=fn)["FunctionArn"]

    done = lam.invoke(FunctionName=fn, Qualifier="$LATEST", DurableExecutionName=run_name,
                      Payload=json.dumps({"tag": run_name}).encode())
    assert json.loads(done["Payload"].read()) == {"seen": run_name}, "the durable run did not finish"

    lister_name, lister_arn = _lister_role(ctx, iam, fn_arn)
    bare = _list_when_allowed(ctx, lister_arn, {"FunctionName": fn}, run_name)
    assert run_name in bare, f"the bare name under its own grant listed {bare!r}"

    scoped, _ = _assume(ctx, lister_arn)
    resource = f"on resource: {fn_arn}:$LATEST"
    qualified_forms = {
        "a qualified function name": {"FunctionName": f"{fn}:$LATEST"},
        "the bare name with a Qualifier": {"FunctionName": fn, "Qualifier": "$LATEST"},
    }
    for label, kw in qualified_forms.items():
        code, msg = _refusal(lambda kw=kw: scoped.list_durable_executions_by_function(**kw))
        assert code == "AccessDeniedException", (
            f"{label} under an unqualified-only grant gave code {code!r}: {msg!r}")
        assert msg.startswith("User: ") and msg.endswith(f"{_ACTION} action") and \
            f"perform: {_ACTION} {resource}" in msg, (
                f"{label} was denied without naming {_ACTION} on the qualified ARN: {msg!r}")

    _grant(iam, lister_name, [fn_arn, f"{fn_arn}:*"])
    for label, kw in qualified_forms.items():
        names = _list_when_allowed(ctx, lister_arn, kw, run_name)
        assert run_name in names, f"{label} once granted listed {names!r}"
    again = _list_when_allowed(ctx, lister_arn, {"FunctionName": fn}, run_name)
    assert run_name in again, f"the bare name under both grants listed {again!r}"

    _delete_function(lam, fn, 240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
