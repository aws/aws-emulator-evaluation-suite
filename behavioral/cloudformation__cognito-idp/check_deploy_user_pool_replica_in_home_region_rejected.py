"""deploy-user-pool-replica-in-home-region-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-user-pool-replica-in-home-region-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "cognito-idp"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete wait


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


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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
    """CreateStack with a unique tag, registering stack cleanup first."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


# ---- Check-specific: the replicated pool, the template, then run(). ----

# The control replica must live outside the pool's home Region; these two Regions both serve user
# pool replication: us-east-1, or us-west-2 when the run is in us-east-1.
_FOREIGN = {"us-east-1": "us-west-2"}
_REPLICA_SETTLE_S = 1500.0
_GONE_S = 900.0


def _foreign_region(home):
    return _FOREIGN.get(home, "us-east-1")


def _encryption_policy(account):
    """Key policy: this account administers; Cognito services encrypt for this account only."""
    users = ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "AccountAdmin", "Effect": "Allow", "Principal": {"AWS": account},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "CognitoCrypto", "Effect": "Allow", "Principal": {"Service": users},
         "Resource": "*", "Condition": {"StringEquals": {"aws:SourceAccount": account}},
         "Action": ["kms:CreateGrant", "kms:Decrypt", "kms:DescribeKey", "kms:Encrypt",
                    "kms:GenerateDataKey", "kms:GenerateDataKeyWithoutPlaintext",
                    "kms:ReEncrypt*"]},
    ]})


def _unknown_in(idp, pool_id):
    """Whether this client's Region answers ResourceNotFoundException for the pool."""
    try:
        idp.describe_user_pool(UserPoolId=pool_id)
    except idp.exceptions.ResourceNotFoundException:
        return True
    return False


def _retire(kms, key_id, regions, box):
    """Schedule the key's deletion once the pool it protects is unknown in every Region."""
    pool_id = box.get("pool")
    if pool_id is not None:
        for idp in regions:
            until(lambda c=idp: _unknown_in(c, pool_id), bool, timeout_s=_GONE_S)
    try:
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    if state != "PendingDeletion":
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _remove_pool(idp, pool_id):
    if _unknown_in(idp, pool_id):
        return
    idp.delete_user_pool(UserPoolId=pool_id)
    until(lambda: _unknown_in(idp, pool_id), bool, timeout_s=_GONE_S)


def _copies(idp, pool_id):
    """{RegionName: row} over every ListUserPoolReplicas page."""
    by_region, token = {}, None
    while True:
        page = (idp.list_user_pool_replicas(UserPoolId=pool_id, NextToken=token) if token
                else idp.list_user_pool_replicas(UserPoolId=pool_id))
        by_region.update({r["RegionName"]: r for r in page.get("UserPoolReplicas", [])})
        token = page.get("NextToken")
        if not token:
            return by_region


def _replica_stack(pool_id, region):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Mirror": {
            "Type": "AWS::Cognito::UserPoolReplica",
            "Properties": {"UserPoolId": pool_id, "RegionName": region},
        }},
    })


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A UserPoolReplica naming the pool's own Region is refused as an existing resource (the primary)
    and rolls back with the pool still alone; naming another Region, it completes as a SECONDARY.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cognito-userpoolreplica.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    other = _foreign_region(ctx.region)
    cf = ctx.client("cloudformation")
    idp = ctx.client("cognito-idp")
    idp_other = ctx.client("cognito-idp", region=other)
    kms = ctx.client("kms")
    kms_other = ctx.client("kms", region=other)
    name = ctx.unique_name("sim2real-cfnuprself-")
    box = {}
    policy = _encryption_policy(ctx.account)
    tag = [{"TagKey": "sim2real", "TagValue": name}]

    # Registered before the pool exists, so LIFO retires each key after the pool is gone.
    meta = kms.create_key(MultiRegion=True, Policy=policy, Tags=tag,
                          Description=f"{name} key for a replicated pool")["KeyMetadata"]
    ctx.on_cleanup(lambda k=meta["KeyId"]: _retire(kms, k, (idp, idp_other), box))
    kms.replicate_key(KeyId=meta["KeyId"], ReplicaRegion=other, Policy=policy, Tags=tag)
    ctx.on_cleanup(lambda k=meta["KeyId"]: _retire(kms_other, k, (idp, idp_other), box))
    until(lambda: kms_other.describe_key(KeyId=meta["KeyId"])["KeyMetadata"]["KeyState"],
          lambda state: state == "Enabled", timeout_s=300.0)

    pool_id = idp.create_user_pool(
        PoolName=name, UserPoolTier="ESSENTIALS", DeletionProtection="INACTIVE",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": meta["Arn"]},
        UserPoolTags={"sim2real": name},
    )["UserPool"]["Id"]
    box["pool"] = pool_id
    ctx.on_cleanup(lambda p=pool_id: _remove_pool(idp, p))
    alone = until(lambda: _copies(idp, pool_id), lambda found: ctx.region in found)

    # The one break: RegionName is the Region the pool already lives in.
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnuprself-home-"),
                          _replica_stack(pool_id, ctx.region))
    status = wait_stack(cf, bad_id, timeout_s=_REPLICA_SETTLE_S)
    assert status == "ROLLBACK_COMPLETE", f"the home-Region replica stack ended {status!r}"
    # Early validation refuses it before any handler runs: the primary already is the pool's
    # replica in its home Region, so the stack would create a resource that exists.
    rows = decisive_rows(stack_events(cf, bad_id), "Mirror")
    assert rows == [], f"a resource handler ran for the refused replica: {rows!r}"
    # The reason names the run's composite identifier: it becomes a placeholder, so the rest of the
    # text is compared exactly and a reason naming any other identifier still fails.
    ident = f"{pool_id}|{ctx.region}"
    refused = [row[:4] + ((row[4] or "").replace(ident, "<pool>|<region>"),) + row[5:]
               for row in validation_rows(cf, bad_id)]
    want = [("Mirror", "NAME_CONFLICT_VALIDATION", "FAILED", "FAIL",
             "Resource of type 'AWS::Cognito::UserPoolReplica' with identifier "
             "'<pool>|<region>' already exists.", "/Resources/Mirror")]
    assert refused == want, f"validation rows {refused!r}, expected {want!r}"
    after = _copies(idp, pool_id)
    assert after == alone, f"the refused stack changed the replica list from {alone!r} to {after!r}"
    assert list(after) == [ctx.region], f"the pool is listed in {sorted(after)!r}"

    # Twin control: the identical template naming another Region completes and adds that copy.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnuprself-away-"),
                           _replica_stack(pool_id, other))
    status = wait_stack(cf, good_id, timeout_s=_REPLICA_SETTLE_S)
    assert status == "CREATE_COMPLETE", (
        f"the control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    grown = until(lambda: _copies(idp, pool_id),
                  lambda found: found.get(other, {}).get("Status") not in (None, "CREATING"))
    shape = {r: (row["Role"], row["Status"]) for r, row in grown.items()}
    assert shape == {ctx.region: ("PRIMARY", "ACTIVE"), other: ("SECONDARY", "INACTIVE")}, (
        f"after the control stack the replica list reads {shape!r}"
    )
    assert idp_other.describe_user_pool(UserPoolId=pool_id)["UserPool"]["Name"] == name, (
        f"the control copy in {other} does not carry the pool's name"
    )

    cf.delete_stack(StackName=good_id)
    status = wait_stack(cf, good_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        timeout_s=_REPLICA_SETTLE_S)
    assert status == "DELETE_COMPLETE", f"the control stack delete ended {status!r}"
    until(lambda: _unknown_in(idp_other, pool_id), bool, timeout_s=_GONE_S)
    _remove_pool(idp, pool_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
