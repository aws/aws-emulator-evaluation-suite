"""deploy-user-pool-replica-round-trip-then-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-user-pool-replica-round-trip-then-stack-delete"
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


def expect_error(fn, code, message, undo=None, placeholders=None):
    """Assert ``fn()`` raises exactly ``(code, message)``, run values swapped per ``placeholders``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for value, mark in (placeholders or {}).items():
            text = text.replace(value, mark)
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the replicated pool, the template, then run(). ----

# A replica must live outside the pool's home Region; these two Regions both serve user pool
# replication: us-east-1, or us-west-2 when the run is in us-east-1.
_FOREIGN = {"us-east-1": "us-west-2"}
_REPLICA_SETTLE_S = 1500.0
_GONE_S = 900.0


def _foreign_region(home):
    return _FOREIGN.get(home, "us-east-1")


def _key_policy(account):
    """Owner administers the key; Cognito and the identity store may use it for this account."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Administer", "Effect": "Allow", "Action": "kms:*", "Resource": "*",
             "Principal": {"AWS": account}},
            {"Sid": "PoolEncryption", "Effect": "Allow", "Resource": "*",
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:DescribeKey",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:GenerateDataKey",
                        "kms:CreateGrant"],
             "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        ],
    })


def _pool_absent(idp, pool_id):
    """True once DescribeUserPool in this client's Region answers ResourceNotFoundException."""
    try:
        idp.describe_user_pool(UserPoolId=pool_id)
    except idp.exceptions.ResourceNotFoundException:
        return True
    return False


def _await_gone(clients, holder):
    """Block until the pool in ``holder`` is unknown in every Region; raise if it outlives _GONE_S."""
    pool_id = holder.get("pool")
    if pool_id is None:
        return
    for client in clients:
        until(lambda c=client: _pool_absent(c, pool_id), bool, timeout_s=_GONE_S)


def _schedule_key_deletion(kms, key_id, clients, holder):
    """Retire a key only after the pool encrypted with it reads as gone everywhere (RF-H8)."""
    _await_gone(clients, holder)
    try:
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    if state != "PendingDeletion":
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _drop_pool(idp, pool_id):
    """Delete the primary pool and wait until its home Region no longer knows it."""
    if _pool_absent(idp, pool_id):
        return
    idp.delete_user_pool(UserPoolId=pool_id)
    until(lambda: _pool_absent(idp, pool_id), bool, timeout_s=_GONE_S)


def _replicas(idp, pool_id):
    """ListUserPoolReplicas across every page, as {RegionName: row}."""
    found, kw = {}, {}
    while True:
        page = idp.list_user_pool_replicas(UserPoolId=pool_id, **kw)
        for row in page.get("UserPoolReplicas", []):
            assert row["RegionName"] not in found, f"Region listed twice: {row!r}"
            found[row["RegionName"]] = row
        if not page.get("NextToken"):
            return found
        kw = {"NextToken": page["NextToken"]}


def _template(pool_id, region, tag_value):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Copy": {
            "Type": "AWS::Cognito::UserPoolReplica",
            "Properties": {"UserPoolId": pool_id, "RegionName": region,
                           "UserPoolTagsAtCreate": {"replica-of": tag_value}},
        }},
        "Outputs": {"CopyRef": {"Value": {"Ref": "Copy"}}},
    })


def _own_tags(idp, arn):
    tags_found = idp.list_tags_for_resource(ResourceArn=arn).get("Tags", {})
    return {k: v for k, v in tags_found.items() if not k.startswith("aws:")}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation UserPoolReplica appears as the pool's SECONDARY copy in its Region, with the
    template's tags, and deleting the stack removes that copy while the primary pool still answers.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cognito-userpoolreplica.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    away = _foreign_region(ctx.region)
    cf = ctx.client("cloudformation")
    idp = ctx.client("cognito-idp")
    idp_away = ctx.client("cognito-idp", region=away)
    kms = ctx.client("kms")
    kms_away = ctx.client("kms", region=away)
    label = ctx.unique_name("sim2real-cfnupr-")
    holder = {}

    # Keys first, so LIFO retires them last, and only once the pool is gone in both Regions.
    key = kms.create_key(MultiRegion=True, Policy=_key_policy(ctx.account),
                         Description=f"{label} replicated user pool key",
                         Tags=[{"TagKey": "sim2real", "TagValue": label}])["KeyMetadata"]
    ctx.on_cleanup(lambda kid=key["KeyId"]: _schedule_key_deletion(
        kms, kid, (idp, idp_away), holder))
    kms.replicate_key(KeyId=key["KeyId"], ReplicaRegion=away, Policy=_key_policy(ctx.account),
                      Tags=[{"TagKey": "sim2real", "TagValue": label}])
    ctx.on_cleanup(lambda kid=key["KeyId"]: _schedule_key_deletion(
        kms_away, kid, (idp, idp_away), holder))
    until(lambda: kms_away.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"],
          lambda state: state == "Enabled", timeout_s=300.0)

    pool_id = idp.create_user_pool(
        PoolName=label, UserPoolTier="ESSENTIALS", DeletionProtection="INACTIVE",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key["Arn"]},
        UserPoolTags={"sim2real": label},
    )["UserPool"]["Id"]
    holder["pool"] = pool_id
    ctx.on_cleanup(lambda pid=pool_id: _drop_pool(idp, pid))

    stack = ctx.unique_name("sim2real-cfnupr-stack-")
    stack_id = create_stack(ctx, cf, stack, _template(pool_id, away, label))
    status = wait_stack(cf, stack_id, timeout_s=_REPLICA_SETTLE_S)
    assert status == "CREATE_COMPLETE", (
        f"replica stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]

    # Ref and the physical id name the copy by its composite identifier (pool id, Region).
    ref = stack_outputs(cf, stack_id)["CopyRef"]
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Copy")["StackResourceDetail"]["PhysicalResourceId"]
    assert (ref, physical) == (f"{pool_id}|{away}",) * 2, (
        f"Ref {ref!r} and physical id {physical!r}, expected the pool id joined to {away!r} by |"
    )

    # The independent list shows the primary in its home Region and the new SECONDARY copy.
    def arn_in(region):
        return f"arn:{partition}:cognito-idp:{region}:{ctx.account}:userpool/{pool_id}"

    listed = until(lambda: _replicas(idp, pool_id),
                   lambda rows: rows.get(away, {}).get("Status") not in (None, "CREATING"))
    want = {
        ctx.region: {"RegionName": ctx.region, "Role": "PRIMARY", "Status": "ACTIVE",
                     "UserPoolArn": arn_in(ctx.region)},
        away: {"RegionName": away, "Role": "SECONDARY", "Status": "INACTIVE",
               "UserPoolArn": arn_in(away)},
    }
    assert listed == want, f"ListUserPoolReplicas read {listed!r}, expected {want!r}"

    # The copy is a real pool in that Region under the same id and name, tagged from the template.
    copy = idp_away.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    seen = (copy["Id"], copy["Name"], copy["Arn"])
    assert seen == (pool_id, label, arn_in(away)), f"the copy reads id/name/arn {seen!r}"
    copy_tags = until(lambda: _own_tags(idp_away, arn_in(away)), bool)
    assert copy_tags == {"replica-of": label, "sim2real": stack}, (
        f"the copy carries tags {copy_tags!r}"
    )

    # Deleting the stack removes the copy alone: the list drops its Region, its Region no longer
    # knows the pool, and the primary keeps answering at home.
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        timeout_s=_REPLICA_SETTLE_S)
    assert status == "DELETE_COMPLETE", (
        f"replica stack delete ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    left = until(lambda: _replicas(idp, pool_id), lambda rows: away not in rows)
    assert left == {ctx.region: want[ctx.region]}, f"after the stack delete the list reads {left!r}"
    until(lambda: _pool_absent(idp_away, pool_id), bool, timeout_s=_GONE_S)
    unknown = ("ResourceNotFoundException", "User pool <pool> does not exist.")
    expect_error(lambda: idp_away.describe_user_pool(UserPoolId=pool_id), *unknown,
                 placeholders={pool_id: "<pool>"})
    home = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert (home["Id"], home["Name"]) == (pool_id, label), (
        f"the primary reads id/name {(home['Id'], home['Name'])!r} after the copy was removed"
    )

    _drop_pool(idp, pool_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
