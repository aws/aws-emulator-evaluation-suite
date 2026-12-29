"""set-type-configuration-replaces-the-whole-hook-configuration."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-type-configuration-replaces-the-whole-hook-configuration"
GROUP = "hooks"
SERVICES = ["cloudformation"]


_APPROVER = '''
def handler(event, context):
    return {"hookStatus": "SUCCESS", "message": "approved",
            "clientRequestToken": event.get("clientRequestToken")}
'''


def _gone_ok(undo, *absent_codes):
    """A cleanup that runs ``undo`` and is quiet only when the thing is already absent."""
    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise
    return _run


def _trusting_role(ctx, iam, name, principal, inline=None):
    """An IAM role ``principal`` may assume, optionally with one inline policy; removed at cleanup."""
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke"),
                                "NoSuchEntity"))
    return arn


def _approver_function(ctx, lam, name, role_arn):
    """A function that approves every hook request; a fresh role is retried while IAM settles."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("approver.py", _APPROVER)
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=name),
                            "ResourceNotFoundException"))
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="approver.handler",
                Role=role_arn, Code={"ZipFile": buf.getvalue()}, Timeout=10,
                Tags={"sim2real": name},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role is refused with this code until Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _activate(ctx, cf, alias, role_arn):
    """Activate the AWS Lambda hook under ``alias``; deactivated at cleanup."""
    ctx.on_cleanup(_gone_ok(lambda: cf.deactivate_type(Type="HOOK", TypeName=alias),
                            "TypeNotFoundException"))
    for attempt in range(8):
        try:
            return cf.activate_type(
                Type="HOOK", TypeName="AWS::Hooks::LambdaHook", PublisherId="aws-hooks",
                TypeNameAlias=alias, ExecutionRoleArn=role_arn,
            )["Arn"]
        except ClientError as exc:
            # The execution role may not be assumable by the hooks service for a few seconds.
            if exc.response["Error"]["Code"] != "CFNRegistryException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _stored(cf, type_arn, want):
    """The hook's default configuration read back, polled until it holds ``want`` (bounded)."""
    deadline = time.monotonic() + 60
    while True:
        answer = cf.batch_describe_type_configurations(TypeConfigurationIdentifiers=[
            {"TypeArn": type_arn, "TypeConfigurationAlias": "default"}])
        assert answer.get("Errors", []) == [], f"reading the configuration failed: {answer['Errors']!r}"
        found = answer["TypeConfigurations"]
        assert len(found) == 1, f"expected one default configuration, got {found!r}"
        if json.loads(found[0]["Configuration"]) == want or time.monotonic() > deadline:
            return found[0]
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A second SetTypeConfiguration on a hook stores exactly the document it carries: members only
    the first document set (filters, extra operations) are dropped, never merged in.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_SetTypeConfiguration.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-hkrp-fn-")
    alias = f"Sim2real::Gate::{ctx.unique_name('Rp')}"
    scoped = ctx.unique_name("sim2real-hkrp-stack-")

    fn_role = _trusting_role(ctx, iam, ctx.unique_name("sim2real-hkrp-fr-"), "lambda.amazonaws.com")
    fn_arn = _approver_function(ctx, lam, fn_name, fn_role)
    hook_role = _trusting_role(
        ctx, iam, ctx.unique_name("sim2real-hkrp-hr-"), "hooks.cloudformation.amazonaws.com",
        {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]})
    type_arn = _activate(ctx, cf, alias, hook_role)
    partition = hook_role.split(":")[1]
    # An activated hook's ARN spells its alias with '-' in place of '::'.
    dashed = alias.replace("::", "-")
    arn_shape = f"arn:{partition}:cloudformation:{ctx.region}:{ctx.account}:type/hook/{dashed}"
    assert type_arn == arn_shape, f"ActivateType returned {type_arn!r}, expected {arn_shape!r}"
    config_shape = re.compile(re.escape(
        f"arn:{partition}:cloudformation:{ctx.region}:{ctx.account}:type-configuration/hook/{dashed}/"
    ) + r"[^/]+")

    # Both documents keep the hook DISABLED: the claim is about what is stored, not invoked.
    full = {"CloudFormationConfiguration": {"HookConfiguration": {
        "HookInvocationStatus": "DISABLED",
        "TargetOperations": ["STACK", "RESOURCE"],
        "FailureMode": "FAIL",
        "Properties": {"LambdaFunction": fn_arn},
        "TargetFilters": {"Actions": ["CREATE", "UPDATE"]},
        "StackFilters": {"FilteringCriteria": "ALL", "StackNames": {"Include": [scoped]}},
    }}}
    lean = {"CloudFormationConfiguration": {"HookConfiguration": {
        "HookInvocationStatus": "DISABLED",
        "TargetOperations": ["STACK"],
        "FailureMode": "WARN",
        "Properties": {"LambdaFunction": fn_arn},
    }}}

    first_arn = cf.set_type_configuration(TypeArn=type_arn, Configuration=json.dumps(full))[
        "ConfigurationArn"]
    assert config_shape.fullmatch(first_arn), (
        f"the first ConfigurationArn {first_arn!r} is not a type-configuration ARN of this hook")
    first = _stored(cf, type_arn, full)
    assert json.loads(first["Configuration"]) == full, (
        f"the first configuration read back as {first['Configuration']!r}")
    assert first["Arn"] == first_arn, (
        f"stored configuration ARN {first['Arn']!r}, SetTypeConfiguration returned {first_arn!r}")

    second_arn = cf.set_type_configuration(TypeArn=type_arn, Configuration=json.dumps(lean))[
        "ConfigurationArn"]
    assert config_shape.fullmatch(second_arn), (
        f"the second ConfigurationArn {second_arn!r} is not a type-configuration ARN of this hook")
    second = _stored(cf, type_arn, lean)
    stored = json.loads(second["Configuration"])
    assert stored == lean, f"after the second SetTypeConfiguration the hook stores {stored!r}"
    hook = stored["CloudFormationConfiguration"]["HookConfiguration"]
    leftover = sorted({"TargetFilters", "StackFilters"} & set(hook))
    assert leftover == [], f"members only the first document set survived: {leftover!r}"
    assert second["Arn"] == second_arn, (
        f"stored configuration ARN {second['Arn']!r}, SetTypeConfiguration returned {second_arn!r}")
    assert (second["Alias"], second["TypeArn"]) == ("default", type_arn), (
        f"stored configuration is alias {second['Alias']!r} of {second['TypeArn']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
