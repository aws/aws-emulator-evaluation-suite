"""cloudcontrol-guard-hook-alias-in-reserved-aws-namespace-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-guard-hook-alias-in-reserved-aws-namespace-rejected"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "cloudformation"]

_HOOK_TYPE = "AWS::CloudFormation::GuardHook"
_RULES = """rule handles_present {
    Resources.*[ Type == 'AWS::CloudFormation::WaitConditionHandle' ] !empty
}
"""
_RULE_KEY = "guard/handles.guard"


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


def _await_request(cc, token: str, budget_s: float = 300.0) -> dict:
    """The Cloud Control ProgressEvent once the request leaves PENDING / IN_PROGRESS."""
    stop = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"Cloud Control request stuck at {event!r} after {budget_s}s")
        time.sleep(2)


def _registered_arn(cf, alias: str, budget_s: float = 90.0) -> str:
    """The registry's ARN for the hook, polled until the type is visible there."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            return cf.describe_type(Type="HOOK", TypeName=alias)["Arn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TypeNotFoundException":
                raise
        if time.monotonic() > stop:
            raise AssertionError(f"the registry never showed hook {alias!r} in {budget_s}s")
        time.sleep(2)


def _remove_hook(cc, hook_arn: str) -> None:
    """Deactivate the hook through Cloud Control; a NotFound outcome means it is already gone."""
    try:
        token = cc.delete_resource(TypeName=_HOOK_TYPE,
                                   Identifier=hook_arn)["ProgressEvent"]["RequestToken"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    event = _await_request(cc, token)
    if event["OperationStatus"] != "SUCCESS" and event.get("ErrorCode") != "NotFound":
        raise AssertionError(f"Cloud Control could not delete the hook: {event!r}")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _rule_bucket(ctx, s3, bucket: str) -> str:
    """A private bucket holding the rule file; returns the rule's s3:// URI."""
    kwargs = {}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_object(Bucket=bucket, Key=_RULE_KEY, Body=_RULES.encode())
    return f"s3://{bucket}/{_RULE_KEY}"


def _hook_role(ctx, iam, role: str, bucket: str) -> str:
    """A role hooks assume, allowed only to read the rule object."""
    arn = iam.create_role(RoleName=role, Tags=[{"Key": "sim2real", "Value": role}],
                          AssumeRolePolicyDocument=json.dumps({
                              "Version": "2012-10-17", "Statement": [{
                                  "Effect": "Allow", "Action": "sts:AssumeRole",
                                  "Principal": {"Service": "hooks.cloudformation.amazonaws.com"}}]}),
                          )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-guard-rules", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": f"arn:{arn.split(':')[1]}:s3:::{bucket}/{_RULE_KEY}"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-guard-rules"),
        "NoSuchEntity"))
    return arn


def _error_of(call) -> tuple:
    """``(code, message)`` of the refusal; a call AWS answers instead raises."""
    try:
        answered = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answered!r}")


def _hook_state(alias: str, rule_uri: str, role_arn: str) -> str:
    return json.dumps({
        "Alias": alias, "RuleLocation": {"Uri": rule_uri}, "ExecutionRole": role_arn,
        "HookStatus": "DISABLED", "FailureMode": "WARN", "TargetOperations": ["STACK"],
    })


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cloud Control answers ValidationException for a Guard hook whose Alias starts with the AWS
    namespace, and CloudFormation's registry holds no such hook, while the same hook under the
    check's own namespace is created and registered.
    """
    cc = ctx.client("cloudcontrol")
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-xsvc-gdalias-").lower()
    rule_uri = _rule_bucket(ctx, s3, bucket)
    role_arn = _hook_role(ctx, iam, ctx.unique_name("sim2real-xsvc-gdalias-"), bucket)
    suffix = uuid.uuid4().hex[:10]
    good = f"Simreal::Aliascheck::G{suffix}"
    reserved = f"Aws::Aliascheck::G{suffix}"

    # Positive control: the hook under the check's own namespace is created and registered.
    made = _await_request(cc, cc.create_resource(
        TypeName=_HOOK_TYPE, DesiredState=_hook_state(good, rule_uri, role_arn),
    )["ProgressEvent"]["RequestToken"])
    hook_arn = made.get("Identifier")
    if hook_arn:
        ctx.on_cleanup(lambda h=hook_arn: _remove_hook(cc, h))
    assert made["OperationStatus"] == "SUCCESS", f"Cloud Control hook create ended {made!r}"
    registered = _registered_arn(cf, good)
    assert registered == hook_arn, (
        f"the registry reads the hook at {registered!r}, Cloud Control named {hook_arn!r}")

    refused = _error_of(lambda: cc.create_resource(
        TypeName=_HOOK_TYPE, DesiredState=_hook_state(reserved, rule_uri, role_arn)))
    expected = ("ValidationException",
                "Model validation failed (#/Alias: failed validation constraint for keyword [pattern])")
    assert refused == expected, f"expected {expected!r}, the create was answered {refused!r}"

    missing = _error_of(lambda: cf.describe_type(Type="HOOK", TypeName=reserved))
    assert missing == ("TypeNotFoundException", f"The type '{reserved}' cannot be found."), (
        f"the registry answers for the refused alias with {missing!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
