"""deploy-guard-hook-encryption-key-without-generate-data-key-rejected-by-set-type-configuration."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-guard-hook-encryption-key-without-generate-data-key-rejected-by-set-type-configuration"
GROUP = "deploy"
SERVICES = ["cloudformation", "kms"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged with its own name, its delete registered before the call."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn()`` raises; an unexpected success fails loudly."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


# ---- Check-specific: a stack's disabled Guard Hook, a customer key, two callers. ----

_RULES_KEY = "guard/queues.guard"
_RULES = """\
rule queues_keep_messages_for_a_day {
    Resources.*[ Type == 'AWS::SQS::Queue' ] {
        Properties.MessageRetentionPeriod >= 86400
    }
}
"""


def _ok_if_missing(undo, *codes):
    """A cleanup running ``undo()``; only the resource's own not-found ``codes`` mean done."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _remove_bucket(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    for obj in listed:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _role(ctx, iam, name: str, trust: dict, actions_by_resource: list) -> str:
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_ok_if_missing(lambda: _remove_role(iam, name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grants", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": acts, "Resource": res}
                      for acts, res in actions_by_resource]}))
    return arn


def _key_policy(account: str, partition: str) -> dict:
    hooks = {"Service": "hooks.cloudformation.amazonaws.com"}
    source = {"aws:SourceAccount": account}
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "AccountAdministers", "Effect": "Allow",
         "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "HooksDescribe", "Effect": "Allow", "Principal": hooks,
         "Action": "kms:DescribeKey", "Resource": "*",
         "Condition": {"StringEquals": source}},
        {"Sid": "HooksUse", "Effect": "Allow", "Principal": hooks,
         "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
         "Condition": {"StringEquals": dict(source, **{
             "kms:EncryptionContext:aws:cloudformation:hooks:service":
                 "hooks.cloudformation.amazonaws.com"})}},
    ]}


def _retire_key(kms, key_id: str) -> None:
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    if state != "PendingDeletion":
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _hook_template(alias: str, rules_uri: str, exec_role: str, guarded_stack: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Guard": {"Type": "AWS::CloudFormation::GuardHook", "Properties": {
            "Alias": alias,
            "RuleLocation": {"Uri": rules_uri},
            "ExecutionRole": exec_role,
            "HookStatus": "DISABLED",
            "FailureMode": "WARN",
            "TargetOperations": ["RESOURCE"],
            "TargetFilters": {"Actions": ["CREATE"]},
            "StackFilters": {"FilteringCriteria": "ALL",
                             "StackNames": {"Include": [guarded_stack]}},
        }}},
        "Outputs": {"GuardArn": {"Value": {"Ref": "Guard"}}},
    })


def _hook_settings(cf, type_arn: str) -> dict:
    got = cf.batch_describe_type_configurations(
        TypeConfigurationIdentifiers=[{"TypeArn": type_arn}])
    assert not got["Errors"] and not got["UnprocessedTypeConfigurations"], (
        f"BatchDescribeTypeConfigurations errors {got['Errors']!r} "
        f"unprocessed {got['UnprocessedTypeConfigurations']!r}")
    configs = got["TypeConfigurations"]
    assert len(configs) == 1, f"expected one configuration of the hook, got {len(configs)}"
    return json.loads(configs[0]["Configuration"])


def _assume(ctx, sts, role_arn: str) -> dict:
    """Temporary credentials of ``role_arn``; a new role's trust can take seconds to apply."""
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn,
                                    RoleSessionName="sim2real-hook-config")["Credentials"]
            return {"aws_access_key_id": creds["AccessKeyId"],
                    "aws_secret_access_key": creds["SecretAccessKey"],
                    "aws_session_token": creds["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _key_readable(ctx, creds: dict, key_arn: str) -> None:
    """DescribeKey as ``creds`` until KMS accepts the new session and the role's policy."""
    kms = ctx.client("kms", creds=creds)
    for attempt in range(10):
        try:
            got = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["Arn"]
            assert got == key_arn, f"DescribeKey as the caller read {got!r}"
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDeniedException",
                                                     "UnrecognizedClientException") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _set_config(cf, type_arn: str, config: dict):
    return cf.set_type_configuration(TypeArn=type_arn, Configuration=json.dumps(config))


def _set_config_once_permitted(cf, type_arn: str, config: dict):
    """SetTypeConfiguration, retried while a new role's inline policy is not yet in effect."""
    for attempt in range(8):
        try:
            return _set_config(cf, type_arn, config)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SetTypeConfiguration naming a customer key for a stack's Guard Hook annotations is refused
    for a caller without kms:GenerateDataKey on that key and leaves the configuration unchanged;
    the same call succeeds for a caller holding it, and the key then reads back in the configuration.

    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/hooks-userguide/hooks-kms-key-policy.html
    """
    cf = ctx.client("cloudformation")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = s3.meta.partition
    bucket = ctx.unique_name("sim2real-xsvc-hookkms-")
    stack = ctx.unique_name("sim2real-xsvc-hookkms-stack-")
    alias = "Simreal::Guard::K" + stack.rsplit("-", 1)[1]

    s3.create_bucket(Bucket=bucket,
                     CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_ok_if_missing(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_object(Bucket=bucket, Key=_RULES_KEY, Body=_RULES.encode())

    key = kms.create_key(Description=f"sim2real hook annotations {stack}",
                         Policy=json.dumps(_key_policy(ctx.account, partition)),
                         Tags=[{"TagKey": "sim2real", "TagValue": stack}])["KeyMetadata"]
    # Registered before the hook exists, so it runs after the hook's stack is deleted.
    ctx.on_cleanup(lambda: _retire_key(kms, key["KeyId"]))

    exec_role = _role(
        ctx, iam, ctx.unique_name("sim2real-xsvc-hookkms-exec-"),
        {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"Service": "hooks.cloudformation.amazonaws.com"}}]},
        [(["s3:GetObject", "s3:GetObjectVersion"],
          f"arn:{partition}:s3:::{bucket}/{_RULES_KEY}")])
    caller_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]}
    configure = (["cloudformation:SetTypeConfiguration",
                  "cloudformation:BatchDescribeTypeConfigurations"], "*")
    short_role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-hookkms-short-"), caller_trust,
                       [configure, (["kms:DescribeKey"], key["Arn"])])
    full_role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-hookkms-full-"), caller_trust,
                      [configure, (["kms:DescribeKey", "kms:GenerateDataKey"], key["Arn"])])

    # The hook's execution role is passed at create; a role not yet usable rolls the stack back.
    for attempt in range(4):
        stack_id = create_stack(
            ctx, cf, f"{stack}-{attempt}",
            _hook_template(alias, f"s3://{bucket}/{_RULES_KEY}", exec_role, f"{stack}-target"))
        status = wait_stack(cf, stack_id)
        if status == "CREATE_COMPLETE":
            break
        delete_stack(cf, stack_id)
        time.sleep(2 ** (attempt + 1))  # IAM propagation has no observable condition to poll
    assert status == "CREATE_COMPLETE", (
        f"hook stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    type_arn = stack_outputs(cf, stack_id)["GuardArn"]

    before = _hook_settings(cf, type_arn)
    hook_conf = before["CloudFormationConfiguration"]["HookConfiguration"]
    assert "EncryptionConfiguration" not in hook_conf, (
        f"the new hook already names an encryption key: {hook_conf['EncryptionConfiguration']!r}")
    with_key = json.loads(json.dumps(before))
    with_key["CloudFormationConfiguration"]["HookConfiguration"]["EncryptionConfiguration"] = {
        "KmsKeyId": key["Arn"]}

    short_creds = _assume(ctx, sts, short_role)
    _key_readable(ctx, short_creds, key["Arn"])
    short_cf = ctx.client("cloudformation", creds=short_creds)
    # Control: the short caller may configure the hook when no key is named.
    _set_config_once_permitted(short_cf, type_arn, before)
    refused = _refusal(lambda: _set_config(short_cf, type_arn, with_key))
    # The caller's session ARN sits between the key ARN and the denied action.
    code, message = refused
    assert code == "ValidationError" and message.startswith(
        f"KMS key validation failed for {key['Arn']}: User: ") and message.endswith(
        f" is not authorized to perform: kms:GenerateDataKey on resource: {key['Arn']} "
        "because no identity-based policy allows the kms:GenerateDataKey action"), (
            f"SetTypeConfiguration without kms:GenerateDataKey answered {refused!r}")
    unchanged = _hook_settings(cf, type_arn)["CloudFormationConfiguration"]["HookConfiguration"]
    assert "EncryptionConfiguration" not in unchanged, (
        f"the refused call still set {unchanged['EncryptionConfiguration']!r}")

    full_creds = _assume(ctx, sts, full_role)
    _key_readable(ctx, full_creds, key["Arn"])
    full_cf = ctx.client("cloudformation", creds=full_creds)
    _set_config_once_permitted(full_cf, type_arn, with_key)
    after = _hook_settings(cf, type_arn)["CloudFormationConfiguration"]["HookConfiguration"]
    assert after.get("EncryptionConfiguration") == {"KmsKeyId": key["Arn"]}, (
        f"after the permitted call the hook's EncryptionConfiguration reads "
        f"{after.get('EncryptionConfiguration')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
