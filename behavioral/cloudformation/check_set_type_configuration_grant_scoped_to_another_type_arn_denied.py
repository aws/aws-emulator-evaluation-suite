"""set-type-configuration-grant-scoped-to-another-type-arn-denied."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-type-configuration-grant-scoped-to-another-type-arn-denied"
GROUP = "hooks"
SERVICES = ["cloudformation"]

_HANDLER = """
def handler(event, context):
    return {"hookStatus": "SUCCESS", "message": "nothing to evaluate",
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


def _until_role_works(ctx, codes, call):
    """Retry ``call`` while a role, policy or session made moments ago is refused with ``codes``."""
    codes = (codes,) if isinstance(codes, str) else tuple(codes)
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9 or _left(ctx) < 60:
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


def _new_role(ctx, iam, name: str, principal: dict, statements: list | None) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape for {name!r}: {arn!r}")
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="grant"),
            "NoSuchEntity"))
    return arn


def _session(ctx, sts, role_arn: str, label: str):
    """A CloudFormation client signed as ``role_arn`` and the assumed-role ARN it acts as."""
    got = _until_role_works(ctx, "AccessDenied", lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=label, DurationSeconds=900))
    c = got["Credentials"]
    creds = {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
             "aws_session_token": c["SessionToken"]}
    caller = got["AssumedRoleUser"]["Arn"]
    role_name = role_arn.rsplit("/", 1)[1]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sts::{ctx.account}:assumed-role/"
                        rf"{re.escape(role_name)}/{re.escape(label)}", caller), (
        f"AssumeRole answered caller ARN {caller!r}")
    return ctx.client("cloudformation", creds=creds), caller


def _hook_configuration(cf, type_arn: str) -> dict:
    confs = cf.batch_describe_type_configurations(
        TypeConfigurationIdentifiers=[{"TypeArn": type_arn}])["TypeConfigurations"]
    assert len(confs) == 1, f"expected one configuration of the hook, read {len(confs)}"
    return json.loads(confs[0]["Configuration"])


def _await_configuration(cf, type_arn: str, want: dict) -> None:
    deadline = time.monotonic() + 120
    while True:
        got = _hook_configuration(cf, type_arn)
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"configuration reads {got!r}, never {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetTypeConfiguration is authorized against the extension's type ARN: a grant whose Resource
    names only another type is denied with AccessDenied and changes nothing, while a grant naming
    this hook's own type ARN configures it.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscloudformation.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sts = ctx.client("sts")
    base = ctx.unique_name("sim2real-hookiam-")
    suffix = re.sub(r"[^A-Za-z0-9]", "", base.rsplit("-", 1)[-1])
    alias = f"Private::Lambda::Iam{suffix}"
    fn_name = f"{base}-fn"

    fn_role = _new_role(ctx, iam, f"{base}-fn", {"Service": "lambda.amazonaws.com"}, None)
    partition = fn_role.split(":")[1]
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    exec_role = _new_role(ctx, iam, f"{base}-exec",
                          {"Service": "hooks.cloudformation.amazonaws.com"},
                          [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                            "Resource": fn_arn}])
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
        rf"Private-Lambda-Iam{suffix}", type_arn), f"ActivateType returned {type_arn!r}"

    # Disabled and filtered to a stack name nothing creates: the hook evaluates nothing.
    start = {"CloudFormationConfiguration": {"HookConfiguration": {
        "HookInvocationStatus": "DISABLED", "TargetOperations": ["STACK"], "FailureMode": "WARN",
        "Properties": {"LambdaFunction": fn_arn},
        "StackFilters": {"FilteringCriteria": "ALL",
                         "StackNames": {"Include": [f"{base}-none"]}}}}}
    cf.set_type_configuration(TypeArn=type_arn, Configuration=json.dumps(start))
    _await_configuration(cf, type_arn, start)
    changed = json.loads(json.dumps(start))
    changed["CloudFormationConfiguration"]["HookConfiguration"]["FailureMode"] = "FAIL"

    caller_principal = {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}
    read_any = {"Effect": "Allow", "Action": "cloudformation:BatchDescribeTypeConfigurations",
                "Resource": "*"}
    other_type = (f"arn:{partition}:cloudformation:{ctx.region}:{ctx.account}:"
                  f"type/hook/Private-Lambda-Elsewhere{suffix}")
    other_role = _new_role(ctx, iam, f"{base}-other", caller_principal, [
        read_any, {"Effect": "Allow", "Action": "cloudformation:SetTypeConfiguration",
                   "Resource": other_type}])
    own_role = _new_role(ctx, iam, f"{base}-own", caller_principal, [
        read_any, {"Effect": "Allow", "Action": "cloudformation:SetTypeConfiguration",
                   "Resource": type_arn}])

    other_cf, other_caller = _session(ctx, sts, other_role, "other")
    # The read the same policy grants proves the policy is in effect before the refused call.
    _until_role_works(ctx, ("AccessDenied", "InvalidClientTokenId"),
                      lambda: _hook_configuration(other_cf, type_arn))
    refused = _refusal(lambda: other_cf.set_type_configuration(
        TypeArn=type_arn, Configuration=json.dumps(changed)))
    action = "cloudformation:SetTypeConfiguration"
    assert refused == ("AccessDenied", f"User: {other_caller} is not authorized to perform: "
                       f"{action} on resource: {type_arn} because no identity-based policy "
                       f"allows the {action} action"), (
        f"SetTypeConfiguration under a grant naming another type answered {refused!r}")
    unchanged = _hook_configuration(cf, type_arn)
    assert unchanged == start, f"the refused call changed the configuration to {unchanged!r}"

    # Control: the same call under a grant naming this hook's own type ARN is permitted.
    own_cf, _ = _session(ctx, sts, own_role, "own")
    cfg_arn = _until_role_works(ctx, ("AccessDenied", "InvalidClientTokenId"),
                            lambda: own_cf.set_type_configuration(
        TypeArn=type_arn, Configuration=json.dumps(changed)))["ConfigurationArn"]
    assert cfg_arn == type_arn.replace(":type/", ":type-configuration/", 1) + "/default", (
        f"SetTypeConfiguration returned configuration ARN {cfg_arn!r}")
    _await_configuration(cf, type_arn, changed)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
