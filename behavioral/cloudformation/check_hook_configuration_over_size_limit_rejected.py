"""hook-configuration-over-size-limit-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hook-configuration-over-size-limit-rejected"
GROUP = "registry"
SERVICES = ["cloudformation"]

_LIMIT = 204800
_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_RULE_KEY = "guard/topics.guard"
_RULE = (
    "rule topics_have_names {\n"
    "    Resources.*[ Type == 'AWS::SNS::Topic' ].Properties.TopicName exists\n"
    "}\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the error ``call()`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the over-size configuration was accepted: {answer!r}")


def _padded(document: dict, size: int) -> str:
    """``document`` as compact JSON, padded with insignificant whitespace to ``size`` characters."""
    compact = json.dumps(document, separators=(",", ":"))
    assert len(compact) < size, f"the unpadded configuration is already {len(compact)} characters"
    return compact[:-1] + " " * (size - len(compact)) + compact[-1]


def _empty_bucket(s3, bucket: str) -> None:
    for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _activate_guard_hook(cfn, alias: str, role_arn: str) -> str:
    """ActivateType of the AWS Guard hook under ``alias``, retried while the new role propagates."""
    for attempt in range(6):
        try:
            return cfn.activate_type(Type="HOOK", PublisherId="aws-hooks",
                                     TypeName="AWS::Hooks::GuardHook", TypeNameAlias=alias,
                                     ExecutionRoleArn=role_arn)["Arn"]
        except ClientError as exc:
            # IAM gives no signal for when a just-created role becomes assumable.
            if exc.response["Error"]["Code"] != "CFNRegistryException" or attempt == 5:
                raise
            time.sleep(2 * (attempt + 1))
    raise AssertionError("ActivateType never answered")


def _stored(cfn, type_arn: str) -> str:
    """The default configuration BatchDescribeTypeConfigurations holds for the hook."""
    answer = cfn.batch_describe_type_configurations(
        TypeConfigurationIdentifiers=[{"TypeArn": type_arn}])
    found = answer["TypeConfigurations"]
    assert len(found) == 1 and not answer.get("Errors"), (
        f"the hook's configurations read {found!r} with errors {answer.get('Errors')!r}")
    return found[0]["Configuration"]


def _stored_when_readable(cfn, type_arn: str, want: dict) -> str:
    """The stored configuration once it parses to ``want``; a new write may lag its read."""
    seen = None
    for attempt in range(10):
        answer = cfn.batch_describe_type_configurations(
            TypeConfigurationIdentifiers=[{"TypeArn": type_arn}])
        found = answer["TypeConfigurations"]
        seen = (found, answer.get("Errors"))
        if len(found) == 1 and json.loads(found[0]["Configuration"]) == want:
            return found[0]["Configuration"]
        time.sleep(min(2 ** attempt, 2))
    raise AssertionError(
        f"the configuration set at the limit never read back; last read {repr(seen)[:600]}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetTypeConfiguration stores a hook configuration of exactly 204,800 characters and refuses
    one of 204,801 with a ValidationError, leaving the stored configuration as it was.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cloudformation-limits.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_SetTypeConfiguration.html
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cfn-hookcfg-").lower()
    placement = ({} if ctx.region == "us-east-1"
                 else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}})
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})
    s3.put_object(Bucket=bucket, Key=_RULE_KEY, Body=_RULE.encode())

    role = ctx.unique_name("sim2real-cfn-hookcfg-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "hooks.cloudformation.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-guard-rule", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/{_RULE_KEY}"}]}))

    alias = "Sim2real::Hookcfg::" + "".join(c for c in ctx.unique_name("H") if c.isalnum())[-24:]
    type_arn = _activate_guard_hook(cfn, alias, role_arn)
    ctx.on_cleanup(_teardown(lambda a=type_arn: cfn.deactivate_type(Arn=a),
                             "TypeNotFoundException"))

    # TargetStacks NONE: the hook is invoked for no stack in the Region.
    settings = {"CloudFormationConfiguration": {"HookConfiguration": {
        "TargetStacks": "NONE", "FailureMode": "WARN",
        "Properties": {"ruleLocation": {"uri": f"s3://{bucket}/{_RULE_KEY}"}}}}}
    at_limit = _padded(settings, _LIMIT)
    over_limit = _padded(settings, _LIMIT + 1)

    stored_arn = cfn.set_type_configuration(TypeArn=type_arn, Configuration=at_limit)[
        "ConfigurationArn"]
    assert stored_arn.startswith(f"arn:aws:cloudformation:{ctx.region}:{ctx.account}:"
                                 "type-configuration/hook/"), (
        f"ConfigurationArn is not a hook configuration ARN of this account: {stored_arn!r}")
    first = _stored_when_readable(cfn, type_arn, settings)

    code, message = _refusal(
        lambda: cfn.set_type_configuration(TypeArn=type_arn, Configuration=over_limit))
    expected = (f"1 validation error detected: Value '{over_limit}' at 'configuration' failed "
                f"to satisfy constraint: Member must have length less than or equal to {_LIMIT}")
    shown = message.replace(over_limit, "<the sent configuration>")
    assert (code, message) == ("ValidationError", expected), (
        f"the over-size configuration was refused with {code!r}: {shown[:600]!r}")

    after = _stored(cfn, type_arn)
    assert after == first, (
        f"the refused configuration changed what is stored: "
        f"{len(first)} -> {len(after)} characters")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
