"""list-durable-executions-qualified-grant-refuses-an-unqualified-request-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-durable-executions-qualified-grant-refuses-an-unqualified-request-rejected"
GROUP = "authorization"
SERVICES = ["lambda"]

_SOURCE = """\
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def handler(event, context: DurableContext):
    return {"tag": event.get("tag")}
"""

_ACTION = "lambda:ListDurableExecutionsByFunction"


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A grant of ListDurableExecutionsByFunction on the qualified function ARN only admits requests
    that name a qualified function: the unqualified name is refused, while a caller also granted
    the unqualified ARN is admitted to the same listing.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-security.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    fn = ctx.unique_name("sim2real-durlistq-")
    exec_role = _execution_role(ctx, iam, fn)
    fn_arn = _make_function(
        ctx, lam, logs, fn,
        Runtime="python3.13", Role=exec_role, Handler="index.handler",
        Code={"ZipFile": _zip("index.py", _SOURCE)}, MemorySize=128, Timeout=30,
        DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
        Tags={"sim2real": CHECK},
    )
    run_name = _one_execution(lam, ctx, fn)

    qualified_only, qualified_arn = _caller(ctx, iam, [f"{fn_arn}:*"])
    either, _ = _caller(ctx, iam, [f"{fn_arn}:*", fn_arn])

    # The qualifier written into the name, the second form the guide counts as qualified.
    listed = _admitted(
        lambda: qualified_only.list_durable_executions_by_function(FunctionName=f"{fn}:$LATEST"),
        run_name,
    )
    assert run_name in listed, (
        f"the qualified request listed {len(listed)} execution(s), none named as the one started"
    )

    code, message = _refusal(
        lambda: qualified_only.list_durable_executions_by_function(FunctionName=fn)
    )
    assert (code, message) == (
        "AccessDeniedException",
        f"User: {qualified_arn} is not authorized to perform: {_ACTION} on resource: {fn_arn} "
        f"because no identity-based policy allows the {_ACTION} action",
    ), f"the unqualified request was refused with {(code, message)!r}"

    owner_view = _names(lam.list_durable_executions_by_function(FunctionName=fn))
    assert run_name in owner_view, (
        f"the unqualified listing holds {len(owner_view)} execution(s), none named as the one started"
    )

    unqualified = _admitted(
        lambda: either.list_durable_executions_by_function(FunctionName=fn), run_name
    )
    assert run_name in unqualified, (
        f"a caller granted the unqualified ARN too listed {len(unqualified)} execution(s), "
        "none named as the one started"
    )


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _names(page: dict) -> set:
    return {e.get("DurableExecutionName") for e in page.get("DurableExecutions", [])}


def _admitted(call, want: str) -> set:
    """Execution names from ``call``, retried while a fresh grant is still AccessDenied or the
    listing has not caught up with ``want``."""
    names: set = set()
    for attempt in range(10):
        try:
            names = _names(call())
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        else:
            if want in names:
                return names
        # IAM exposes no propagation signal for a new role's policy; back off and stop.
        time.sleep(min(2 ** attempt, 15))
    return names


def _one_execution(lam, ctx, fn: str) -> str:
    """Start one durable execution of ``fn`` and read until it has SUCCEEDED; returns its name."""
    run_name = ctx.unique_name("run-")
    started = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
        Payload=json.dumps({"tag": run_name}).encode(), DurableExecutionName=run_name,
    )
    assert started["StatusCode"] == 202, f"the durable start answered {started['StatusCode']!r}"
    final = _wait_for(
        lambda: _status(lam, started["DurableExecutionArn"]),
        lambda s: s in ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"),
        budget_s=120, what="the durable execution in a terminal status",
    )
    assert final == "SUCCEEDED", f"the durable execution ended {final!r}"
    return run_name


def _status(lam, exec_arn: str):
    """The execution's status, or None while the execution is not readable yet."""
    try:
        return lam.get_durable_execution(DurableExecutionArn=exec_arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _caller(ctx, iam, resources: list):
    """A role of this check's own, allowed only the list action on ``resources``, assumed."""
    name = ctx.unique_name("sim2real-durlistq-caller-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    policy = "list-only"
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Action": _ACTION, "Resource": resources}]}
    iam.put_role_policy(RoleName=name, PolicyName=policy, PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName=policy), "NoSuchEntity",
    ))
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="durable-list")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    c = assumed["Credentials"]
    client = ctx.client("lambda", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })
    return client, assumed["AssumedRoleUser"]["Arn"]


def _execution_role(ctx, iam, fn: str) -> str:
    """The function's role: only the checkpoint and state reads its own executions make."""
    name = ctx.unique_name("sim2real-durlistq-exec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    partition = arn.split(":")[1]
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": [fn_arn, f"{fn_arn}:*"],
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="own-executions", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="own-executions"), "NoSuchEntity",
    ))
    return arn


def _zip(name: str, text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, text)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(probe, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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


def _make_function(ctx, lam, logs, name: str, **kwargs) -> str:
    """CreateFunction, retrying only while the new role cannot yet be assumed; waits for Active."""
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(FunctionName=name, **kwargs)["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "cannot be assumed" not in err.get(
                "Message", ""
            ) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    _wait_for(
        lambda: lam.get_function_configuration(FunctionName=name),
        lambda c: c.get("State") == "Active" and c.get("LastUpdateStatus") in (None, "Successful"),
        budget_s=180, what=f"{name} Active and settled",
    )
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
