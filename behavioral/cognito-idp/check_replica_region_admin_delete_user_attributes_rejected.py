"""replica-region-admin-delete-user-attributes-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replica-region-admin-delete-user-attributes-rejected"
GROUP = "multi-region-replication"
SERVICES = ["cognito-idp"]

_REPLICA_WAIT_S = 1500
_SYNC_WAIT_S = 300
_NOT_ENABLED = "This operation is not enabled in this region for this User Pool"
_SETTLING = ("PENDING_CREATE", "CREATING", "PENDING_DELETE", "DELETING", "UPDATING")
_SETTLED = ("ACTIVE", "INACTIVE")


def _refusal(call):
    """(code, message) of the ClientError call() raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _code(exc):
    return exc.response["Error"]["Code"]


def _seconds(ctx, wanted):
    """The smaller of a wait's own bound and what the runner still allows."""
    left = ctx.time_left()
    return wanted if left is None else max(0.0, min(wanted, left - 30))


def _wait_for(ctx, read, done, wanted_s, what):
    """Poll read() until done(value), backing off from 2 s to 20 s; fail naming the last value."""
    deadline = time.monotonic() + _seconds(ctx, wanted_s)
    pause, last = 2.0, None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen in time; last read {last!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _replica_status(idp, pool_id, region):
    for replica in idp.list_user_pool_replicas(UserPoolId=pool_id)["UserPoolReplicas"]:
        if replica["RegionName"] == region:
            return replica["Status"]
    return None


def _attributes(idp, pool_id, user):
    """The user's attributes as a dict, or the error code the read answered."""
    try:
        got = idp.admin_get_user(UserPoolId=pool_id, Username=user)
    except ClientError as exc:
        return _code(exc)
    return {a["Name"]: a["Value"] for a in got.get("UserAttributes", [])}


def _key_policy(account):
    service = ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]
    owned = {"StringEquals": {"aws:SourceAccount": account}}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Owner", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "UserPoolData", "Effect": "Allow", "Principal": {"Service": service},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKeyWithoutPlaintext"],
             "Resource": "*", "Condition": owned},
            {"Sid": "UserPoolDescribe", "Effect": "Allow", "Principal": {"Service": service},
             "Action": "kms:DescribeKey", "Resource": "*", "Condition": owned},
        ],
    })


def _retire_key(kms, key_id):
    """Schedule the key's deletion at the shortest window; an already-gone key is fine."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if _code(exc) != "NotFoundException":
            raise


def _delete_user(idp, pool_id, user):
    try:
        idp.admin_delete_user(UserPoolId=pool_id, Username=user)
    except ClientError as exc:
        if _code(exc) not in ("UserNotFoundException", "ResourceNotFoundException"):
            raise


def _delete_pool(ctx, idp, replica_idp, pool_id):
    """Delete the pool and wait until neither Region still describes it."""
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if _code(exc) != "ResourceNotFoundException":
            raise
    for client in (idp, replica_idp):
        def gone(c=client):
            try:
                c.describe_user_pool(UserPoolId=pool_id)
            except ClientError as exc:
                if _code(exc) == "ResourceNotFoundException":
                    return True
                raise
            return False

        _wait_for(ctx, gone, bool, 600, "the deleted user pool to disappear")


def _delete_replica(ctx, idp, pool_id, region):
    """Wait out a settling replica, delete it, and wait until the pool lists it no more."""
    status = _wait_for(
        ctx, lambda: _replica_status(idp, pool_id, region),
        lambda s: s not in _SETTLING, 1200, "the replica to settle before deletion",
    )
    if status is None:
        return
    try:
        idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
    except ClientError as exc:
        if _code(exc) != "ResourceNotFoundException":
            raise
    _wait_for(
        ctx, lambda: _replica_status(idp, pool_id, region),
        lambda s: s is None, 1200, "the deleted replica to leave the replica list",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A secondary Region of a replicated user pool refuses AdminDeleteUserAttributes and keeps
    the attribute in both Regions; the primary accepts the same call and the replica follows it."""
    # A replica needs a second Region.
    replica_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    idp = ctx.client("cognito-idp")
    replica_idp = ctx.client("cognito-idp", region=replica_region)
    kms = ctx.client("kms")
    replica_kms = ctx.client("kms", region=replica_region)
    policy = _key_policy(ctx.account)
    key_tags = [{"TagKey": "sim2real", "TagValue": CHECK}]

    key = kms.create_key(
        MultiRegion=True,
        Description=ctx.unique_name("sim2real-pool-mrk-"),
        Policy=policy,
        Tags=key_tags,
    )["KeyMetadata"]
    ctx.on_cleanup(lambda: _retire_key(kms, key["KeyId"]))
    kms.replicate_key(KeyId=key["KeyId"], ReplicaRegion=replica_region, Policy=policy, Tags=key_tags)
    ctx.on_cleanup(lambda: _retire_key(replica_kms, key["KeyId"]))
    _wait_for(
        ctx, lambda: replica_kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"],
        lambda s: s == "Enabled", 120, "the replica key to become Enabled",
    )

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mrr-pool-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key["Arn"]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: _delete_pool(ctx, idp, replica_idp, pool_id))

    user = ctx.unique_name("sim2real-mrr-user-")
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=user,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "given_name", "Value": "Mirela"}],
    )
    ctx.on_cleanup(lambda: _delete_user(idp, pool_id, user))

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=replica_region)
    ctx.on_cleanup(lambda: _delete_replica(ctx, idp, pool_id, replica_region))
    status = _wait_for(
        ctx, lambda: _replica_status(idp, pool_id, replica_region),
        lambda s: s is not None and s not in _SETTLING, _REPLICA_WAIT_S, "the replica to be created",
    )
    assert status in _SETTLED, f"a new replica settled as {status!r}, expected one of {_SETTLED}"

    seen = _wait_for(
        ctx, lambda: _attributes(replica_idp, pool_id, user),
        lambda a: isinstance(a, dict), _SYNC_WAIT_S, "the user to reach the replica Region",
    )
    assert seen.get("given_name") == "Mirela", f"the replica holds attributes {seen!r}"

    refused = _refusal(
        lambda: replica_idp.admin_delete_user_attributes(
            UserPoolId=pool_id, Username=user, UserAttributeNames=["given_name"]
        )
    )
    assert refused == ("OperationNotEnabledException", _NOT_ENABLED), (
        f"AdminDeleteUserAttributes in the secondary Region answered {refused!r}"
    )
    for region, client in ((ctx.region, idp), (replica_region, replica_idp)):
        kept = _attributes(client, pool_id, user)
        assert isinstance(kept, dict), f"AdminGetUser in {region} answered {kept!r}, expected the user"
        assert kept.get("given_name") == "Mirela", (
            f"after the refusal {region} holds attributes {kept!r}, expected given_name 'Mirela'"
        )

    idp.admin_delete_user_attributes(
        UserPoolId=pool_id, Username=user, UserAttributeNames=["given_name"]
    )
    primary = _attributes(idp, pool_id, user)
    assert isinstance(primary, dict), f"AdminGetUser in {ctx.region} answered {primary!r}"
    assert "given_name" not in primary, f"the primary still holds given_name: {primary!r}"
    synced = _wait_for(
        ctx, lambda: _attributes(replica_idp, pool_id, user),
        lambda a: isinstance(a, dict) and "given_name" not in a, _SYNC_WAIT_S,
        "the primary's deletion to reach the replica",
    )
    assert synced.get("sub") == primary.get("sub"), (
        f"the replica's sub {synced.get('sub')!r} differs from the primary's {primary.get('sub')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
