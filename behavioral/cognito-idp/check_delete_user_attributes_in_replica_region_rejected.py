"""delete-user-attributes-in-replica-region-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-user-attributes-in-replica-region-rejected"
GROUP = "replication"
SERVICES = ["cognito-idp"]

_NOT_ENABLED = ("OperationNotEnabledException", "This operation is not enabled in this region for this User Pool")
_REPLICA_READY_S = 900.0  # a new replica provisions for minutes before it settles INACTIVE
_ACTIVATE_S = 300.0
_REPLICA_GONE_S = 1200.0
_POOL_GONE_S = 120.0
_KEY_READY_S = 120.0


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _status(idp, pool_id: str, region: str):
    for replica in idp.list_user_pool_replicas(UserPoolId=pool_id)["UserPoolReplicas"]:
        if replica["RegionName"] == region:
            return replica["Status"]
    return None


def _remove_replica(idp, pool_id: str, region: str) -> None:
    """Deactivate an ACTIVE replica, delete it once INACTIVE, and wait until it is unlisted."""
    state = _poll(lambda: _status(idp, pool_id, region), lambda s: s != "CREATING", _REPLICA_READY_S,
                  "replica out of CREATING")
    if state == "ACTIVE":
        idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
        state = _poll(lambda: _status(idp, pool_id, region), lambda s: s in ("INACTIVE", None), _ACTIVATE_S,
                      "replica INACTIVE")
    if state == "INACTIVE":
        idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
    _poll(lambda: _status(idp, pool_id, region), lambda s: s is None, _REPLICA_GONE_S, "replica unlisted")


def _remove_pool(idp, pool_id: str) -> None:
    """Delete the pool and wait until DescribeUserPool reports it gone."""
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def gone() -> bool:
        try:
            idp.describe_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(gone, bool, _POOL_GONE_S, "user pool deleted")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """An ACTIVE replica Region serves GetUser for a primary-issued access token but refuses
    DeleteUserAttributes with OperationNotEnabledException; the attribute stays and the primary deletes it.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    # A replica lives in a second Region; us-east-1 unless the account is already there.
    other = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    kms = ctx.client("kms")
    kms_other = ctx.client("kms", region=other)
    idp = ctx.client("cognito-idp")
    idp_other = ctx.client("cognito-idp", region=other)

    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Owner", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "UserPoolEncryption", "Effect": "Allow",
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKeyWithoutPlaintext",
                        "kms:DescribeKey"],
             "Resource": "*"},
        ],
    })
    key = kms.create_key(
        MultiRegion=True,
        Policy=policy,
        Description=ctx.unique_name("sim2real-replica-attrs-"),
        Tags=[{"TagKey": "sim2real", "TagValue": "replica-delete-user-attributes"}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    kms.replicate_key(KeyId=key["KeyId"], ReplicaRegion=other, Policy=policy)
    ctx.on_cleanup(lambda k=key["KeyId"]: kms_other.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    _poll(lambda: kms_other.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"],
          lambda s: s == "Enabled", _KEY_READY_S, "replica key Enabled")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-replica-attrs-"),
        UserPoolTier="PLUS",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key["Arn"]},
        UserPoolTags={"sim2real": "replica-delete-user-attributes"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda p=pool_id: _remove_pool(idp, p))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="replica-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("sim2real-replica-user-")
    password = "Replica-Attrs-6t!"
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "given_name", "Value": "Mira"}, {"Name": "family_name", "Value": "Okafor"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)
    access_token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]

    def primary_attrs() -> dict:
        user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
        return {a["Name"]: a["Value"] for a in user["UserAttributes"]}

    idp.delete_user_attributes(AccessToken=access_token, UserAttributeNames=["given_name"])
    attrs = primary_attrs()
    assert "given_name" not in attrs and attrs.get("family_name") == "Okafor", (
        f"the primary Region's DeleteUserAttributes left {attrs!r}"
    )

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=other)
    ctx.on_cleanup(lambda p=pool_id: _remove_replica(idp, p, other))
    settled = _poll(lambda: _status(idp, pool_id, other), lambda s: s not in ("CREATING", None),
                    _REPLICA_READY_S, "replica provisioned")
    assert settled == "INACTIVE", f"a provisioned replica settled {settled!r}, expected 'INACTIVE'"
    idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=other, Status="ACTIVE")
    _poll(lambda: _status(idp, pool_id, other), lambda s: s == "ACTIVE", _ACTIVATE_S, "replica ACTIVE")

    def replica_user():
        try:
            user = idp_other.get_user(AccessToken=access_token)
        except ClientError as exc:
            return exc.response["Error"]["Code"]
        return {a["Name"]: a["Value"] for a in user["UserAttributes"]}

    # The replica Region serves the token once the activated pool and its users have replicated.
    seen = _poll(replica_user, lambda u: isinstance(u, dict) and u.get("family_name") == "Okafor",
                 _ACTIVATE_S, "replica GetUser serving the replicated user")
    assert "given_name" not in seen, f"the replica serves an attribute the primary deleted: {seen!r}"

    got = _refusal(lambda: idp_other.delete_user_attributes(AccessToken=access_token,
                                                            UserAttributeNames=["family_name"]))
    assert got == _NOT_ENABLED, f"DeleteUserAttributes in the replica Region answered {got!r}, expected {_NOT_ENABLED!r}"

    assert primary_attrs().get("family_name") == "Okafor", "the refused replica-Region delete removed family_name"
    again = replica_user()
    assert isinstance(again, dict) and again.get("family_name") == "Okafor", (
        f"after the refusal the replica Region's GetUser answered {again!r}"
    )

    idp.delete_user_attributes(AccessToken=access_token, UserAttributeNames=["family_name"])
    assert "family_name" not in primary_attrs(), "the primary Region did not delete family_name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
