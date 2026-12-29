"""get-user-on-inactive-replica-rejected-until-active."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-user-on-inactive-replica-rejected-until-active"
GROUP = "replication"
SERVICES = ["cognito-idp"]

# Creating and removing a secondary replica takes minutes; the budget follows this declaration.
_REPLICA_WAIT_S = 1500.0
_REFUSED_HERE = (
    "OperationNotEnabledException",
    "This operation is not enabled in this region for this User Pool",
)


def _cap(ctx, wanted: float) -> float:
    """A wait no longer than ``wanted`` that still ends a minute before the runner's budget."""
    left = ctx.time_left()
    return wanted if left is None else max(30.0, min(wanted, left - 60.0))


def _poll(read, ok, limit_s: float, label: str):
    """Re-read until ``ok(value)``; a timeout raises with ``label`` and the last value read."""
    end = time.monotonic() + limit_s
    delay = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{label}: still {value!r} after {limit_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.6, 20.0)


def _refused(fn):
    """The ``(code, message)`` that ``fn`` is refused with; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _status(idp, pool_id: str, username: str):
    """UserStatus as AdminGetUser reports it, or the error code while the user is not readable."""
    try:
        return idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _replica_entry(idp, pool_id: str, region: str):
    """This pool's replica in ``region`` as ListUserPoolReplicas reports it, or None."""
    token = None
    while True:
        page = idp.list_user_pool_replicas(UserPoolId=pool_id, **({"NextToken": token} if token else {}))
        for entry in page.get("UserPoolReplicas", []):
            if entry["RegionName"] == region:
                return entry
        token = page.get("NextToken")
        if not token:
            return None


def _remove_replica(ctx, idp, pool_id: str, region: str) -> None:
    """Bring the replica to INACTIVE, delete it, and wait until the primary stops listing it."""
    limit = _cap(ctx, _REPLICA_WAIT_S)
    entry = _poll(lambda: _replica_entry(idp, pool_id, region),
                  lambda e: e is None or e["Status"] in ("ACTIVE", "INACTIVE"),
                  limit, "replica settling before removal")
    if entry is None:
        return
    if entry["Status"] == "ACTIVE":
        idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
        _poll(lambda: _replica_entry(idp, pool_id, region),
              lambda e: e is None or e["Status"] == "INACTIVE", limit, "replica deactivating")
    delay = 2.0
    for tries_left in range(7, -1, -1):
        try:
            idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # A replica mid-transition refuses its delete with InvalidParameterException.
            if code != "InvalidParameterException" or not tries_left:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)
    _poll(lambda: _replica_entry(idp, pool_id, region), lambda e: e is None, limit, "replica removal")


def _pool_absent(idp, pool_id: str) -> bool:
    try:
        idp.describe_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _remove_pool(ctx, idp, far_idp, pool_id: str, done: dict) -> None:
    """Delete the pool and wait until neither Region describes it, so its key can then go."""
    delay = 2.0
    for tries_left in range(7, -1, -1):
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                break
            # Deletion is refused while the replica it just removed is still detaching.
            if code != "InvalidParameterException" or not tries_left:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)
    limit = _cap(ctx, _REPLICA_WAIT_S)
    _poll(lambda: _pool_absent(idp, pool_id), bool, limit, "pool deletion in the primary Region")
    _poll(lambda: _pool_absent(far_idp, pool_id), bool, limit, "pool deletion in the replica Region")
    done["pool_gone"] = True


def _schedule_key_deletion(kms, key_id: str, done: dict) -> None:
    """Retire the key only after the pool that encrypts with it no longer exists."""
    if not done.get("pool_gone"):
        raise AssertionError("the key was left enabled because its user pool was not confirmed deleted")
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _directory_key(ctx, kms, far_kms, far_region: str, done: dict) -> str:
    """A symmetric multi-Region key the pool's directory is encrypted with, replicated to ``far_region``."""
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "OwnerManages", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "CognitoUsesKey", "Effect": "Allow",
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*",
                        "kms:DescribeKey", "kms:CreateGrant"],
             "Resource": "*"},
        ],
    })
    meta = kms.create_key(MultiRegion=True, Policy=policy,
                          Description="sim2real directory key for a replicated user pool",
                          Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    ctx.on_cleanup(lambda k=meta["KeyId"]: _schedule_key_deletion(kms, k, done))
    key_shape = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/mrk-[0-9a-f]{{32}}"
    assert re.fullmatch(key_shape, meta["Arn"]), (
        f"CreateKey MultiRegion returned an Arn of length {len(meta['Arn'])} not shaped as a "
        f"multi-Region key of this account and Region"
    )
    far_kms_replica = kms.replicate_key(KeyId=meta["KeyId"], ReplicaRegion=far_region, Policy=policy,
                                        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])
    ctx.on_cleanup(lambda k=meta["KeyId"]: _schedule_key_deletion(far_kms, k, done))
    assert far_kms_replica["ReplicaKeyMetadata"]["KeyId"] == meta["KeyId"], (
        f"the replica key id {far_kms_replica['ReplicaKeyMetadata']['KeyId']!r} differs from the primary's"
    )
    _poll(lambda: far_kms.describe_key(KeyId=meta["KeyId"])["KeyMetadata"]["KeyState"],
          lambda s: s == "Enabled", _cap(ctx, 180.0), "replica key enabling")
    return meta["Arn"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An INACTIVE secondary replica refuses GetUser with OperationNotEnabledException for a token the
    primary issued; once the replica is ACTIVE the same token reads the same user there.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    # The replica lives in a second Region; any replication Region other than the primary works.
    far_region = "us-east-1" if ctx.region != "us-east-1" else "us-east-2"
    idp = ctx.client("cognito-idp")
    far_idp = ctx.client("cognito-idp", region=far_region)
    done: dict = {}
    key_arn = _directory_key(ctx, ctx.client("kms"), ctx.client("kms", region=far_region),
                             far_region, done)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-replica-getuser-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: _remove_pool(ctx, idp, far_idp, pool_id, done))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[A-Za-z0-9]+", pool_id), (
        f"CreateUserPool returned an Id of length {len(pool_id)} not shaped <region>_<suffix>"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="replica-getuser",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[A-Za-z0-9]+", client_id), (
        f"CreateUserPoolClient returned a ClientId of length {len(client_id)} that is not alphanumeric"
    )

    username = ctx.unique_name("reader-")
    password = f"Rd7%{secrets.token_hex(8)}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
                          UserAttributes=[{"Name": "family_name", "Value": "Major"}])
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)
    token = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]
    assert isinstance(token, str) and token, "InitiateAuth returned an empty AccessToken"
    here = idp.get_user(AccessToken=token)
    here_attrs = {a["Name"]: a["Value"] for a in here["UserAttributes"]}
    assert here["Username"] == username and here_attrs.get("family_name") == "Major", (
        f"GetUser in the primary read {here['Username']!r} with family_name {here_attrs.get('family_name')!r}"
    )

    created = idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=far_region)
    ctx.on_cleanup(lambda: _remove_replica(ctx, idp, pool_id, far_region))
    assert created["UserPoolReplica"]["Role"] == "SECONDARY", (
        f"CreateUserPoolReplica returned role {created['UserPoolReplica'].get('Role')!r}"
    )
    _poll(lambda: _replica_entry(idp, pool_id, far_region),
          lambda e: e is not None and e["Status"] == "INACTIVE",
          _cap(ctx, _REPLICA_WAIT_S), "the new replica reaching INACTIVE")
    # AdminGetUser is served by an INACTIVE replica, so it shows when the user has replicated.
    _poll(lambda: _status(far_idp, pool_id, username), lambda s: s == "CONFIRMED",
          _cap(ctx, 600.0), "the user replicating")

    got = _refused(lambda: far_idp.get_user(AccessToken=token))
    assert got == _REFUSED_HERE, f"GetUser on the INACTIVE replica answered {got!r}"
    again = idp.get_user(AccessToken=token)
    assert again["Username"] == username, f"the primary's GetUser then read {again['Username']!r}"

    idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=far_region, Status="ACTIVE")
    active = _poll(lambda: _replica_entry(idp, pool_id, far_region),
                   lambda e: e is not None and e["Status"] == "ACTIVE",
                   _cap(ctx, _REPLICA_WAIT_S), "the replica reaching ACTIVE")
    assert active["Role"] == "SECONDARY", f"the activated replica's role is {active['Role']!r}"

    def far_read():
        try:
            return far_idp.get_user(AccessToken=token)
        except ClientError as exc:
            # Activation reaches the replica's endpoint shortly after the primary lists it ACTIVE.
            if exc.response["Error"]["Code"] == "OperationNotEnabledException":
                return None
            raise

    there = _poll(far_read, lambda r: r is not None, _cap(ctx, 300.0), "GetUser on the ACTIVE replica")
    there_attrs = {a["Name"]: a["Value"] for a in there["UserAttributes"]}
    assert there["Username"] == username, f"GetUser on the ACTIVE replica read {there['Username']!r}"
    assert there_attrs == here_attrs, (
        f"the ACTIVE replica returned attributes {sorted(there_attrs)!r}, the primary {sorted(here_attrs)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
