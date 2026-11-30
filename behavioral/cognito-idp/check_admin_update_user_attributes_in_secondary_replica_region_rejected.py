"""admin-update-user-attributes-in-secondary-replica-region-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-update-user-attributes-in-secondary-replica-region-rejected"
GROUP = "replication"
SERVICES = ["cognito-idp"]

# A replica takes minutes to provision and to delete; the budget follows this declaration.
_REPLICA_WAIT_S = 1500.0
_NOT_ENABLED = "This operation is not enabled in this region for this User Pool"


def _seconds(ctx, cap: float, floor: float = 30.0) -> float:
    """A wait bound under what is left of the runner's budget, never below ``floor``."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(floor, min(cap, left - 60.0))


def _refusal(fn):
    """The (code, message) the call is refused with; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _until(read, done, budget_s: float, what: str):
    """Poll ``read`` until ``done`` holds on its value; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _given_name(cognito, pool_id: str, username: str):
    """The user's given_name as AdminGetUser reads it, or the error code when it cannot be read."""
    try:
        user = cognito.admin_get_user(UserPoolId=pool_id, Username=username)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return {a["Name"]: a["Value"] for a in user["UserAttributes"]}.get("given_name")


def _replica(cognito, pool_id: str, region: str):
    for entry in cognito.list_user_pool_replicas(UserPoolId=pool_id)["UserPoolReplicas"]:
        if entry["RegionName"] == region:
            return entry
    return None


def _drop_replica(ctx, cognito, pool_id: str, region: str) -> None:
    """Deactivate and delete the replica, then wait until the primary no longer lists it."""
    budget = _seconds(ctx, _REPLICA_WAIT_S)
    entry = _until(
        lambda: _replica(cognito, pool_id, region),
        lambda e: e is None or e["Status"] in ("ACTIVE", "INACTIVE"),
        budget, "the replica reaching a state it can be deleted from",
    )
    if entry is None:
        return
    if entry["Status"] == "ACTIVE":
        cognito.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
        _until(
            lambda: _replica(cognito, pool_id, region),
            lambda e: e is None or e["Status"] == "INACTIVE",
            budget, "the replica returning to INACTIVE",
        )
    pause = 2.0
    for attempt in range(8):
        try:
            cognito.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            # A replica that is still settling refuses the delete; back off and ask again.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    _until(lambda: _replica(cognito, pool_id, region), lambda e: e is None, budget, "the replica being removed")


def _gone(client, pool_id: str) -> bool:
    try:
        client.describe_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_pool(ctx, cognito, replica_cognito, pool_id: str, pool_state: dict) -> None:
    """Delete the pool, then wait until neither Region can describe it before its key is released."""
    pause = 2.0
    for attempt in range(8):
        try:
            cognito.delete_user_pool(UserPoolId=pool_id)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                break
            # The pool refuses deletion while a replica it just dropped is still attached.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    budget = _seconds(ctx, _REPLICA_WAIT_S)
    _until(lambda: _gone(cognito, pool_id), bool, budget, "the user pool leaving the primary Region")
    _until(lambda: _gone(replica_cognito, pool_id), bool, budget, "the user pool leaving the replica Region")
    pool_state["deleted"] = True


def _release_key(kms, key_id: str, pool_state: dict) -> None:
    """Schedule the key's deletion only once the user pool that encrypts with it is gone."""
    if not pool_state.get("deleted"):
        raise AssertionError("key kept enabled: the user pool encrypting with it was not deleted")
    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _multi_region_key(ctx, kms, replica_kms, replica_region: str, pool_state: dict) -> str:
    """A multi-Region key the pool encrypts with, replicated into the replica Region."""
    account = ctx.client("sts").get_caller_identity()["Account"]
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AccountAdministers",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "UserPoolEncrypts",
                "Effect": "Allow",
                "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
                "Action": [
                    "kms:DescribeKey", "kms:CreateGrant", "kms:Encrypt", "kms:Decrypt",
                    "kms:GenerateDataKey", "kms:GenerateDataKeyWithoutPlaintext",
                    "kms:ReEncryptFrom", "kms:ReEncryptTo",
                ],
                "Resource": "*",
            },
        ],
    })
    key = kms.create_key(
        MultiRegion=True,
        Policy=policy,
        Description="directory key for a replicated user pool",
        Tags=[{"TagKey": "check", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _release_key(kms, k, pool_state))
    arn_shape = rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/mrk-[0-9a-f]{{32}}"
    assert re.fullmatch(arn_shape, key["Arn"]), f"a multi-Region key's ARN has shape {arn_shape}, got {key['Arn']!r}"
    assert key["Arn"].endswith(f":key/{key['KeyId']}"), f"the key id {key['KeyId']!r} is not the ARN's key id"
    kms.replicate_key(
        KeyId=key["KeyId"], ReplicaRegion=replica_region, Policy=policy,
        Tags=[{"TagKey": "check", "TagValue": CHECK}],
    )
    ctx.on_cleanup(lambda k=key["KeyId"]: _release_key(replica_kms, k, pool_state))
    _until(
        lambda: replica_kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"],
        lambda state: state == "Enabled",
        _seconds(ctx, 120.0),
        "the replica key becoming Enabled",
    )
    return key["Arn"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A secondary replica refuses AdminUpdateUserAttributes with OperationNotEnabledException and
    keeps the old value; the same call in the primary Region succeeds and replicates to it.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    # Any Region that supports user pool replication, other than the primary, can hold the
    # replica; us-east-1, or us-west-2 when the primary is us-east-1, both support it.
    replica_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    cognito = ctx.client("cognito-idp")
    replica_cognito = ctx.client("cognito-idp", region=replica_region)
    pool_state: dict = {}
    key_arn = _multi_region_key(
        ctx, ctx.client("kms"), ctx.client("kms", region=replica_region), replica_region, pool_state
    )

    pool_id = cognito.create_user_pool(
        PoolName=ctx.unique_name(),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
        UserPoolTags={"check": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: _drop_pool(ctx, cognito, replica_cognito, pool_id, pool_state))
    pool_shape = rf"{re.escape(ctx.region)}_[A-Za-z0-9]+"
    assert re.fullmatch(pool_shape, pool_id), f"a user pool id has shape {pool_shape}, got {pool_id!r}"

    username = ctx.unique_name()
    cognito.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "given_name", "Value": "Ada"}],
    )
    ctx.on_cleanup(lambda: _drop_user(cognito, pool_id, username))

    cognito.create_user_pool_replica(UserPoolId=pool_id, RegionName=replica_region)
    ctx.on_cleanup(lambda: _drop_replica(ctx, cognito, pool_id, replica_region))

    settled = _until(
        lambda: _replica(cognito, pool_id, replica_region),
        lambda entry: entry is not None and entry["Status"] == "INACTIVE",
        _seconds(ctx, _REPLICA_WAIT_S),
        "the replica settling INACTIVE",
    )
    assert settled["Role"] == "SECONDARY", f"the new replica's role is {settled['Role']!r}, expected 'SECONDARY'"

    # The replica serves AdminGetUser once the directory has synchronised.
    seen = _until(
        lambda: _given_name(replica_cognito, pool_id, username),
        lambda value: value == "Ada",
        _seconds(ctx, 600.0),
        "the user replicating to the secondary Region",
    )
    assert seen == "Ada", f"the replica reads given_name {seen!r}"

    refused = _refusal(
        lambda: replica_cognito.admin_update_user_attributes(
            UserPoolId=pool_id, Username=username,
            UserAttributes=[{"Name": "given_name", "Value": "Grace"}],
        )
    )
    assert refused == ("OperationNotEnabledException", _NOT_ENABLED), (
        f"AdminUpdateUserAttributes in the secondary Region answered {refused!r}"
    )

    primary_after = _given_name(cognito, pool_id, username)
    assert primary_after == "Ada", f"the refused update changed the primary's given_name to {primary_after!r}"
    replica_after = _given_name(replica_cognito, pool_id, username)
    assert replica_after == "Ada", f"the refused update changed the replica's given_name to {replica_after!r}"

    cognito.admin_update_user_attributes(
        UserPoolId=pool_id, Username=username,
        UserAttributes=[{"Name": "given_name", "Value": "Grace"}],
    )
    primary_now = _given_name(cognito, pool_id, username)
    assert primary_now == "Grace", f"the primary's update left given_name {primary_now!r}"
    replicated = _until(
        lambda: _given_name(replica_cognito, pool_id, username),
        lambda value: value == "Grace",
        _seconds(ctx, 600.0),
        "the primary's update replicating to the secondary Region",
    )
    assert replicated == "Grace", f"the replica reads given_name {replicated!r} after the primary's update"


def _drop_user(cognito, pool_id: str, username: str) -> None:
    try:
        cognito.admin_delete_user(UserPoolId=pool_id, Username=username)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("UserNotFoundException", "ResourceNotFoundException"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
