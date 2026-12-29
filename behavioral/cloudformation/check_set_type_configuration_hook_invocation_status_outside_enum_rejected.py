"""set-type-configuration-hook-invocation-status-outside-enum-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-type-configuration-hook-invocation-status-outside-enum-rejected"
GROUP = "hooks"
SERVICES = ["cloudformation"]

_HANDLER = """
def handler(event, context):
    return {"hookStatus": "SUCCESS", "message": "no finding",
            "clientRequestToken": event.get("clientRequestToken")}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx) -> float:
    left = ctx.time_left()
    return 900.0 if left is None else left


def _until_role_works(ctx, code: str, call):
    """Retry ``call`` while a role or policy created moments ago is still refused with ``code``."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9 or _left(ctx) < 60:
                raise
            time.sleep(min(2 ** attempt, 15))  # IAM changes expose no readiness to poll
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _role(ctx, iam, name: str, service: str, statements: list | None) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape for {name!r}: {arn!r}")
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="invoke"),
            "NoSuchEntity"))
    return arn


def _configuration(cf, type_arn: str) -> dict:
    confs = cf.batch_describe_type_configurations(
        TypeConfigurationIdentifiers=[{"TypeArn": type_arn}])["TypeConfigurations"]
    assert len(confs) == 1, f"expected one configuration of the hook, read {len(confs)}"
    return json.loads(confs[0]["Configuration"])


def _settle(cf, type_arn: str, want: dict) -> None:
    deadline = time.monotonic() + 120
    while True:
        got = _configuration(cf, type_arn)
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"configuration reads {got!r}, never {want!r}")
        time.sleep(2)


def _with_status(conf: dict, status: str) -> dict:
    out = json.loads(json.dumps(conf))
    out["CloudFormationConfiguration"]["HookConfiguration"]["HookInvocationStatus"] = status
    return out


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetTypeConfiguration on an activated Lambda hook refuses a HookInvocationStatus outside
    ENABLED and DISABLED and keeps the stored configuration; its legal neighbour DISABLED is stored.

    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/hooks-userguide/hook-configuration-schema.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    base = ctx.unique_name("sim2real-hookenum-")
    suffix = re.sub(r"[^A-Za-z0-9]", "", base.rsplit("-", 1)[-1])
    alias = f"Private::Lambda::Enum{suffix}"
    fn_name = f"{base}-fn"

    fn_role = _role(ctx, iam, f"{base}-fn", "lambda.amazonaws.com", None)
    fn_arn = (f"arn:{fn_role.split(':')[1]}:lambda:{ctx.region}:{ctx.account}:"
              f"function:{fn_name}")
    exec_role = _role(ctx, iam, f"{base}-exec", "hooks.cloudformation.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}])
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    created = _until_role_works(ctx, "InvalidParameterValueException", lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.13", Role=fn_role, Handler="index.handler",
        Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags={"sim2real": fn_name}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    assert created["FunctionArn"] == fn_arn, f"function ARN {created['FunctionArn']!r}"

    type_arn = _until_role_works(ctx, "CFNRegistryException", lambda: cf.activate_type(
        Type="HOOK", PublisherId="aws-hooks", TypeName="AWS::Hooks::LambdaHook",
        TypeNameAlias=alias, ExecutionRoleArn=exec_role))["Arn"]
    ctx.on_cleanup(_teardown(lambda: cf.deactivate_type(Arn=type_arn), "TypeNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:type/hook/"
        rf"Private-Lambda-Enum{suffix}", type_arn), f"ActivateType returned {type_arn!r}"

    # Filtered to a stack name nothing creates, so the hook evaluates nothing while enabled.
    enabled = {"CloudFormationConfiguration": {"HookConfiguration": {
        "HookInvocationStatus": "ENABLED", "TargetOperations": ["STACK"], "FailureMode": "WARN",
        "Properties": {"LambdaFunction": fn_arn},
        "StackFilters": {"FilteringCriteria": "ALL",
                         "StackNames": {"Include": [f"{base}-none"]}}}}}
    cf.set_type_configuration(TypeArn=type_arn, Configuration=json.dumps(enabled))
    _settle(cf, type_arn, enabled)

    refused = _refusal(lambda: cf.set_type_configuration(
        TypeArn=type_arn, Configuration=json.dumps(_with_status(enabled, "PAUSED"))))
    member = "#/CloudFormationConfiguration/HookConfiguration"
    want = (f"Configuration validation failed for type {alias} with message: "
            f"{member}: #: only 1 subschema matches out of 2\n"
            f"{member}/HookInvocationStatus: #: only 1 subschema matches out of 2\n"
            f"{member}/HookInvocationStatus: failed validation constraint for keyword [enum]")
    assert refused == ("CFNRegistryException", want), (
        f"SetTypeConfiguration with HookInvocationStatus PAUSED answered {refused!r}")
    kept = _configuration(cf, type_arn)
    assert kept == enabled, f"the refused call changed the stored configuration to {kept!r}"

    disabled = _with_status(enabled, "DISABLED")
    cfg_arn = cf.set_type_configuration(
        TypeArn=type_arn, Configuration=json.dumps(disabled))["ConfigurationArn"]
    assert cfg_arn == type_arn.replace(":type/", ":type-configuration/", 1) + "/default", (
        f"SetTypeConfiguration returned configuration ARN {cfg_arn!r}")
    _settle(cf, type_arn, disabled)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
