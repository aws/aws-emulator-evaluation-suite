"""deactivate-enabled-hook-deprecates-it-and-drops-its-configuration."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deactivate-enabled-hook-deprecates-it-and-drops-its-configuration"
GROUP = "registry"
SERVICES = ["cloudformation"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_RULE = "rule queue_names_are_set {\n    Resources.*[ Type == 'AWS::SQS::Queue' ].Properties.QueueName exists\n}\n"


def _refusal(call):
    """``(code, message)`` of the error ``call()`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _swallow(undo, *gone):
    """A cleanup that runs ``undo`` and returns quietly only on the resource's not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _rule_bucket(ctx, s3) -> str:
    """A private bucket of the check's own holding only the Guard rule file."""
    name = ctx.unique_name("sim2real-cfn-hookoff-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **placement)

    def _drop():
        try:
            for obj in s3.list_objects_v2(Bucket=name).get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _LABEL})
    s3.put_object(Bucket=name, Key="rules/queues.guard", Body=_RULE.encode())
    return name


def _hook_role(ctx, iam, bucket: str) -> str:
    """A role the hooks service assumes, allowed to read only the rule object."""
    name = ctx.unique_name("sim2real-cfn-hookoff-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "hooks.cloudformation.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_LABEL)["Role"]["Arn"]

    def _drop():
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_swallow(_drop, "NoSuchEntity"))
    read = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/rules/queues.guard"}]}
    iam.put_role_policy(RoleName=name, PolicyName="read-rule", PolicyDocument=json.dumps(read))
    return arn


def _activate(cfn, alias: str, role_arn: str) -> str:
    """ActivateType for the Guard hook under ``alias``; a fresh role may need a moment to be usable."""
    for attempt in range(8):
        try:
            return cfn.activate_type(Type="HOOK", PublisherId="aws-hooks",
                                     TypeName="AWS::Hooks::GuardHook", TypeNameAlias=alias,
                                     ExecutionRoleArn=role_arn)["Arn"]
        except ClientError as exc:
            # A just-created role is not yet assumable; nothing reports when it becomes so.
            if exc.response["Error"]["Code"] != "CFNRegistryException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    raise AssertionError("unreachable")


def _settings(bucket: str, gated: str, status: str) -> str:
    """The hook's configuration: ``status``, warning only, on CREATE of one named stack."""
    return json.dumps({"CloudFormationConfiguration": {"HookConfiguration": {
        "HookInvocationStatus": status,
        "FailureMode": "WARN",
        "TargetOperations": ["STACK"],
        "TargetFilters": {"Actions": ["CREATE"]},
        # A hook acts on every stack of the Region; this names one stack the check never creates.
        "StackFilters": {"FilteringCriteria": "ALL", "StackNames": {"Include": [gated]}},
        "Properties": {"ruleLocation": {"uri": f"s3://{bucket}/rules/queues.guard"}},
    }}})


def _invocation_status(cfn, type_arn: str) -> str:
    """HookInvocationStatus of the hook's default configuration."""
    found = cfn.batch_describe_type_configurations(
        TypeConfigurationIdentifiers=[{"TypeArn": type_arn}])["TypeConfigurations"]
    assert len(found) == 1, f"configurations of the hook: {found!r}"
    return json.loads(found[0]["Configuration"])["CloudFormationConfiguration"][
        "HookConfiguration"]["HookInvocationStatus"]


def _configuration_errors(cfn, type_arn: str) -> list:
    """The errors BatchDescribeTypeConfigurations reports for the hook's default configuration."""
    answer = cfn.batch_describe_type_configurations(
        TypeConfigurationIdentifiers=[{"TypeArn": type_arn}])
    assert answer["TypeConfigurations"] == [], f"configurations still read {answer['TypeConfigurations']!r}"
    return answer["Errors"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeactivateType is accepted on a hook whose configuration is still ENABLED: the hook reads back
    DEPRECATED under its alias and its configuration is deleted with it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DeactivateType.html"""
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = _rule_bucket(ctx, s3)
    role_arn = _hook_role(ctx, iam, bucket)
    alias = f"Sim2real::Hookoff::{ctx.unique_name('H')[-20:].replace('-', '')}"
    gated = ctx.unique_name("sim2real-cfn-hookoff-never-")

    type_arn = _activate(cfn, alias, role_arn)
    ctx.on_cleanup(_swallow(lambda: cfn.deactivate_type(Arn=type_arn), "TypeNotFoundException"))
    arn_prefix = f"arn:aws:cloudformation:{ctx.region}:{ctx.account}:type/hook/"
    assert type_arn.startswith(arn_prefix) and len(type_arn) > len(arn_prefix), (
        f"the activated hook's Arn is not a hook type ARN of this account and Region: {type_arn!r}")
    cfn.set_type_configuration(TypeArn=type_arn, Configuration=_settings(bucket, gated, "ENABLED"))
    assert _invocation_status(cfn, type_arn) == "ENABLED", "the hook's configuration did not read ENABLED"
    live = cfn.describe_type(Arn=type_arn)
    assert (live["DeprecatedStatus"], live["TypeName"]) == ("LIVE", alias), (
        f"the activated hook read {live['DeprecatedStatus']!r} {live['TypeName']!r}")

    cfn.deactivate_type(Arn=type_arn)
    after = cfn.describe_type(Arn=type_arn)
    assert (after["DeprecatedStatus"], after["TypeName"]) == ("DEPRECATED", alias), (
        f"the hook after DeactivateType: {after['DeprecatedStatus']!r} {after['TypeName']!r}")
    errors = _configuration_errors(cfn, type_arn)
    shape = [(e.get("ErrorCode"), e.get("ErrorMessage"),
              e.get("TypeConfigurationIdentifier", {}).get("TypeArn")) for e in errors]
    assert shape == [("404", "TypeConfiguration not found", type_arn)], (
        f"reading the deactivated hook's configuration reported {errors!r}")
    code, message = _refusal(lambda: cfn.set_type_configuration(
        TypeArn=type_arn, Configuration=_settings(bucket, gated, "ENABLED")))
    assert code == "TypeNotFoundException", f"configuring the deactivated hook answered code {code!r}"
    # The message names the hook's alias between these fixed ends.
    assert message.startswith("The type '") and message.endswith("' cannot be found."), (
        f"configuring the deactivated hook answered {message!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
