"""admin-delete-user-in-secondary-replica-region-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-delete-user-in-secondary-replica-region-rejected"
GROUP = "multi-region-replication"
SERVICES = ["cognito-idp"]

_UNAVAILABLE = "This operation is not enabled in this region for this User Pool"
_NO_USER = "User does not exist."
_HAS_REPLICA = (
    "Cannot delete user pool that has secondary replicas. "
    "Please delete all replicas before deleting the user pool."
)
# Replica provisioning and removal take minutes; every wait is also capped by the run's time left.
_PROVISION_CAP_S = 1200.0
_REMOVAL_CAP_S = 900.0


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an accepted call raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused; it answered keys {sorted(answer)!r}")


def _until(ctx, probe, what: str, cap_s: float):
    """First truthy ``probe()``; reads at once, backs off from 1 s, raises when the cap or run ends."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(30.0, min(cap_s, left - 90.0))
    deadline = time.monotonic() + budget
    pause = 1.0
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _replica_status(idp, pool_id: str, region: str):
    """The replica's status in ``region`` as the primary lists it, or None when unlisted."""
    rows = idp.list_user_pool_replicas(UserPoolId=pool_id)["UserPoolReplicas"]
    return next((r["Status"] for r in rows if r["RegionName"] == region), None)


def _out_of_creating(idp, pool_id: str, region: str):
    """[status] once the replica is past CREATING ([None] when unlisted), else None."""
    status = _replica_status(idp, pool_id, region)
    return None if status == "CREATING" else [status]


def _provisioned(idp, pool_id: str, region: str):
    """The replica's status once it is listed and past CREATING, else None."""
    status = _replica_status(idp, pool_id, region)
    return None if status in (None, "CREATING") else status


def _pool_absent(idp, pool_id: str) -> bool:
    try:
        idp.describe_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _cmk_policy(account: str) -> str:
    """Owner administration plus the Cognito principals the data-protection guide names."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "CognitoUse", "Effect": "Allow",
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"],
             "Resource": "*", "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        ],
    })


def _retire_key(kms, key_id: str):
    """Schedule one Region's copy of the key for deletion; a copy already pending is left alone."""

    def retire() -> None:
        try:
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)

    return retire


def _remove_replica(ctx, idp, remote, pool_id: str, region: str):
    """Let the replica settle, deactivate it if active, delete it, and wait until both Regions forget it."""

    def remove() -> None:
        status = _until(ctx, lambda: _out_of_creating(idp, pool_id, region), "replica leaving CREATING",
                        _PROVISION_CAP_S)[0]
        if status == "ACTIVE":
            idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
            _until(ctx, lambda: _replica_status(idp, pool_id, region) == "INACTIVE",
                   "replica deactivation", _REMOVAL_CAP_S)
        if status in ("ACTIVE", "INACTIVE"):
            try:
                idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        _until(ctx, lambda: _replica_status(idp, pool_id, region) is None, "replica unlisted", _REMOVAL_CAP_S)
        _until(ctx, lambda: _pool_absent(remote, pool_id), "replica Region dropping the pool", _REMOVAL_CAP_S)

    return remove


def _remove_pool(ctx, idp, pool_id: str):
    """Delete the pool, backing off while a removed replica is still detaching, then confirm it is gone."""

    def remove() -> None:
        pause = 2.0
        for attempt in range(10):
            try:
                idp.delete_user_pool(UserPoolId=pool_id)
                break
            except ClientError as exc:
                err = exc.response["Error"]
                if err["Code"] == "ResourceNotFoundException":
                    return
                if (err["Code"], err.get("Message")) != ("InvalidParameterException", _HAS_REPLICA) or attempt == 9:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 60.0)
        _until(ctx, lambda: _pool_absent(idp, pool_id), "pool deletion", _REMOVAL_CAP_S)

    return remove


def _drop_user(idp, pool_id: str, username: str):
    def drop() -> None:
        try:
            idp.admin_delete_user(UserPoolId=pool_id, Username=username)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("UserNotFoundException", "ResourceNotFoundException"):
                raise

    return drop


def _served_user(remote, pool_id: str, username: str):
    """AdminGetUser's answer once the replica Region serves the user, None while it is catching up."""
    try:
        return remote.admin_get_user(UserPoolId=pool_id, Username=username)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "UserNotFoundException"):
            return None
        raise


def _user_present(idp, pool_id: str, username: str) -> bool:
    """Whether AdminGetUser still answers for the user; only UserNotFoundException means absent."""
    try:
        idp.admin_get_user(UserPoolId=pool_id, Username=username)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "UserNotFoundException":
            return False
        raise
    return True


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A secondary replica Region refuses AdminDeleteUser with OperationNotEnabledException and the user
    stays readable in both Regions; the primary Region's identical delete removes the user, and the
    replica then stops serving it.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    # Replication needs a second Region; us-east-1 unless the run is already there.
    other = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    idp = ctx.client("cognito-idp")
    remote = ctx.client("cognito-idp", region=other)
    kms = ctx.client("kms")
    kms_other = ctx.client("kms", region=other)
    label = [{"TagKey": "sim2real", "TagValue": CHECK}]

    policy = _cmk_policy(ctx.account)
    key = kms.create_key(MultiRegion=True, Policy=policy, Tags=label,
                         Description=ctx.unique_name("sim2real-behav-mrr-del-"))["KeyMetadata"]
    ctx.on_cleanup(_retire_key(kms, key["KeyId"]))
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/mrk-[0-9a-f]{{32}}",
                        key["Arn"]), f"a multi-Region key ARN is not shaped .../key/mrk-<32 hex>: {len(key['Arn'])} chars"
    kms.replicate_key(KeyId=key["KeyId"], ReplicaRegion=other, Policy=policy, Tags=label)
    ctx.on_cleanup(_retire_key(kms_other, key["KeyId"]))
    _until(ctx, lambda: kms_other.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"] == "Enabled",
           "replica key enabled", 300.0)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-mrr-del-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key["Arn"]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_remove_pool(ctx, idp, pool_id))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"the pool id is not shaped <region>_<suffix>: {len(pool_id)} chars"
    )

    member = ctx.unique_name("sim2real-behav-member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop_user(idp, pool_id, member))

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=other)
    ctx.on_cleanup(_remove_replica(ctx, idp, remote, pool_id, other))
    settled = _until(ctx, lambda: _provisioned(idp, pool_id, other), "replica provisioning", _PROVISION_CAP_S)
    assert settled == "INACTIVE", f"a new replica settles INACTIVE; it reads {settled!r}"

    seen = _until(ctx, lambda: _served_user(remote, pool_id, member), "the replica serving the user",
                  _PROVISION_CAP_S)
    assert seen["Username"] == member, "the replica's AdminGetUser named a different user"

    refused = _refusal(lambda: remote.admin_delete_user(UserPoolId=pool_id, Username=member))
    assert refused == ("OperationNotEnabledException", _UNAVAILABLE), (
        f"AdminDeleteUser in the replica Region answered {refused!r}"
    )
    still_remote = remote.admin_get_user(UserPoolId=pool_id, Username=member)
    assert still_remote["Username"] == member, "after the refused delete the replica named a different user"
    still_home = idp.admin_get_user(UserPoolId=pool_id, Username=member)
    assert still_home["Username"] == member, "after the refused delete the primary named a different user"

    idp.admin_delete_user(UserPoolId=pool_id, Username=member)
    _until(ctx, lambda: not _user_present(idp, pool_id, member), "the primary dropping the user", 120.0)
    home_gone = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=member))
    assert home_gone == ("UserNotFoundException", _NO_USER), (
        f"the primary's AdminGetUser after its delete answered {home_gone!r}"
    )
    _until(ctx, lambda: not _user_present(remote, pool_id, member), "the replica dropping the user",
           _REMOVAL_CAP_S)
    remote_gone = _refusal(lambda: remote.admin_get_user(UserPoolId=pool_id, Username=member))
    assert remote_gone == ("UserNotFoundException", _NO_USER), (
        f"the replica's AdminGetUser after the primary's delete answered {remote_gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
