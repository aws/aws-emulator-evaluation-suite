"""create-function-durable-kms-key-arn-pattern-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-durable-kms-key-arn-pattern-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def shout(step_context, word):
    return word.upper()


@durable_execution
def handler(event, context: DurableContext):
    return {"loud": context.step(shout(event["word"]))}
'''
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_POLICIES = (
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy",
)
_KEY_PATTERN = r"(arn:(aws[a-zA-Z-]*)?:[a-z0-9-.]+:.*)|()"


def _teardown(undo, *not_found: str):
    """A cleanup that treats only ``not_found`` codes as already gone and raises otherwise."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-durkms-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _POLICIES:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create(lam, name: str, role_arn: str, key_arn: str):
    """CreateFunction with ``key_arn`` as DurableConfig.KMSKeyArn, waiting out role propagation."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=30, Tags={"sim2real": CHECK},
                DurableConfig={"ExecutionTimeout": 90, "RetentionPeriodInDays": 1,
                               "KMSKeyArn": key_arn},
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))  # IAM propagation exposes no condition to poll
    raise AssertionError("the execution role never became assumable by Lambda")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction refuses a DurableConfig.KMSKeyArn that is a key alias rather than an ARN and
    creates nothing; the empty value is accepted and the durable function runs to completion.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-durkms-")
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"

    role_arn = _execution_role(ctx)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    # Registered before the refused create, so a target that accepts it is still cleaned up.
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    alias_ref = "alias/sim2real-durable-payloads"
    got = _refusal(lambda: _create(lam, fn, role_arn, alias_ref))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{alias_ref}' at 'durableConfig.kMSKeyArn' failed "
        f"to satisfy constraint: Member must satisfy regular expression pattern: {_KEY_PATTERN}",
    ), f"a key alias as DurableConfig.KMSKeyArn gave {got!r}"

    gone = _refusal(lambda: lam.get_function(FunctionName=fn))
    assert gone == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
        f"after the refused create, GetFunction gave {gone!r}"
    )

    made = _create(lam, fn, role_arn, "")
    assert made["FunctionArn"] == fn_arn, "the created function's ARN has an unexpected shape"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    durable = lam.get_function_configuration(FunctionName=fn).get("DurableConfig")
    assert durable is not None and durable.get("ExecutionTimeout") == 90, (
        f"the accepted durable configuration reads back as {durable!r}"
    )
    version = lam.publish_version(FunctionName=fn)["Version"]

    out = lam.invoke(FunctionName=fn, Qualifier=version, Payload=json.dumps({"word": "go"}).encode())
    payload = json.loads(out["Payload"].read())
    assert out.get("FunctionError") is None, f"the durable invoke failed: {payload!r}"
    assert payload == {"loud": "GO"}, f"the durable execution returned {payload!r}"
    status = lam.get_durable_execution(DurableExecutionArn=out["DurableExecutionArn"])["Status"]
    assert status == "SUCCEEDED", f"the durable execution ended {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
