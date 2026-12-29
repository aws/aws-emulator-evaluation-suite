"""set-type-configuration-disabled-lambda-hook-skips-named-stacks-until-reenabled."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-type-configuration-disabled-lambda-hook-skips-named-stacks-until-reenabled"
GROUP = "hooks"
SERVICES = ["cloudformation"]

_HANDLER = """
def handler(event, context):
    return {"hookStatus": "SUCCESS", "message": "template accepted",
            "clientRequestToken": event.get("clientRequestToken")}
"""

_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}

_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
})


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


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _left(ctx) -> float:
    left = ctx.time_left()
    return 900.0 if left is None else left


def _retry_new_role(ctx, code: str, call):
    """Retry ``call`` while a role created moments ago is refused with ``code``."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9 or _left(ctx) < 60:
                raise
            time.sleep(min(2 ** attempt, 15))  # a new role exposes no readiness to poll
    raise AssertionError("unreachable")


def _role(ctx, iam, name: str, service: str, policy: dict | None) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape for {name!r}: {arn!r}")
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="invoke",
                            PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="invoke"),
            "NoSuchEntity"))
    return arn


def _stack_status(cf, stack_id: str, ctx) -> str:
    deadline = time.monotonic() + max(30.0, min(600.0, _left(ctx) - 120))
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} at its deadline")
        time.sleep(2)


def _delete_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + 600
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete ended {status!r}")
        time.sleep(2)


def _create_stack(ctx, cf, name: str) -> str:
    stack_id = cf.create_stack(StackName=name, TemplateBody=_TEMPLATE,
                               Tags=[{"Key": "sim2real", "Value": name}])["StackId"]
    ctx.on_cleanup(lambda s=stack_id: _delete_stack(cf, s))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
        rf"{re.escape(name)}/[0-9a-f-]{{36}}", stack_id), f"CreateStack returned {stack_id!r}"
    status = _stack_status(cf, stack_id, ctx)
    assert status == "CREATE_COMPLETE", f"stack {name!r} ended {status!r}, not CREATE_COMPLETE"
    return stack_id


def _hook_rows(cf, stack_id: str, alias: str) -> list:
    """``(HookStatus, HookInvocationPoint, HookFailureMode)`` of the hook's finished events."""
    rows = []
    for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        for e in page["StackEvents"]:
            if e.get("HookType") == alias and e.get("HookStatus") != "HOOK_IN_PROGRESS":
                rows.append((e.get("HookStatus"), e.get("HookInvocationPoint"),
                             e.get("HookFailureMode")))
    return rows


def _set_status(ctx, cf, type_arn: str, conf: dict, status: str) -> None:
    want = json.loads(json.dumps(conf))
    want["CloudFormationConfiguration"]["HookConfiguration"]["HookInvocationStatus"] = status
    cfg_arn = cf.set_type_configuration(TypeArn=type_arn,
                                        Configuration=json.dumps(want))["ConfigurationArn"]
    assert cfg_arn.startswith(type_arn.replace(":type/", ":type-configuration/", 1) + "/"), (
        f"SetTypeConfiguration returned configuration ARN {cfg_arn!r} for type {type_arn!r}")
    deadline = time.monotonic() + 120
    while True:
        got = cf.batch_describe_type_configurations(
            TypeConfigurationIdentifiers=[{"TypeArn": type_arn}])
        confs = got["TypeConfigurations"]
        if confs and json.loads(confs[0]["Configuration"]) == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"configuration never read back as {status}: {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """SetTypeConfiguration with HookInvocationStatus DISABLED stops an activated Lambda hook
    from evaluating the stacks its filter names, and ENABLED makes it evaluate them again.

    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/hooks-userguide/hooks-disable-enable.html
    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/hooks-userguide/lambda-hooks-activate-hooks.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    base = ctx.unique_name("sim2real-hookoff-")
    suffix = re.sub(r"[^A-Za-z0-9]", "", base.rsplit("-", 1)[-1])
    alias = f"Private::Lambda::Off{suffix}"
    names = [f"{base}-on", f"{base}-off", f"{base}-back"]

    fn_role = _role(ctx, iam, f"{base}-fn", "lambda.amazonaws.com", None)
    fn_name = f"{base}-fn"
    fn_arn = f"arn:{fn_role.split(':')[1]}:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    exec_role = _role(ctx, iam, f"{base}-exec", "hooks.cloudformation.amazonaws.com", {
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]})

    created = _retry_new_role(ctx, "InvalidParameterValueException", lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.13", Role=fn_role, Handler="index.handler",
        Code={"ZipFile": _zip(_HANDLER)}, Timeout=10, Tags={"sim2real": fn_name}))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    assert created["FunctionArn"] == fn_arn, f"function ARN {created['FunctionArn']!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    type_arn = _retry_new_role(ctx, "CFNRegistryException", lambda: cf.activate_type(
        Type="HOOK", PublisherId="aws-hooks", TypeName="AWS::Hooks::LambdaHook",
        TypeNameAlias=alias, ExecutionRoleArn=exec_role))["Arn"]
    ctx.on_cleanup(_teardown(lambda: cf.deactivate_type(Arn=type_arn), "TypeNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:type/hook/"
        rf"Private-Lambda-Off{suffix}", type_arn), f"ActivateType returned {type_arn!r}"

    conf = {"CloudFormationConfiguration": {"HookConfiguration": {
        "TargetOperations": ["STACK"],
        "FailureMode": "WARN",
        "Properties": {"LambdaFunction": fn_arn},
        # Hooks act account-wide in the Region; the filter keeps this one to the check's stacks.
        "StackFilters": {"FilteringCriteria": "ALL", "StackNames": {"Include": names}},
    }}}
    want_row = [("HOOK_COMPLETE_SUCCEEDED", "PRE_PROVISION", "WARN")]

    _set_status(ctx, cf, type_arn, conf, "ENABLED")
    on_id = _create_stack(ctx, cf, names[0])
    on_rows = _hook_rows(cf, on_id, alias)
    assert on_rows == want_row, f"the enabled hook's rows on a named stack were {on_rows!r}"

    _set_status(ctx, cf, type_arn, conf, "DISABLED")
    off_id = _create_stack(ctx, cf, names[1])
    off_rows = _hook_rows(cf, off_id, alias)
    assert off_rows == [], f"the disabled hook still evaluated a named stack: {off_rows!r}"
    described = cf.describe_type(Arn=type_arn)
    assert (described["Type"], described["TypeName"], described["DeprecatedStatus"]) == (
        "HOOK", alias, "LIVE"), (
        f"disabling changed the activation: {described['Type']!r} {described['TypeName']!r} "
        f"{described['DeprecatedStatus']!r}")

    _set_status(ctx, cf, type_arn, conf, "ENABLED")
    back_id = _create_stack(ctx, cf, names[2])
    back_rows = _hook_rows(cf, back_id, alias)
    assert back_rows == want_row, f"the re-enabled hook's rows on a named stack were {back_rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
