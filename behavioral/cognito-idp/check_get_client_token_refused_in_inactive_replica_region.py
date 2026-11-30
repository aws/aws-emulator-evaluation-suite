"""get-client-token-refused-in-inactive-replica-region."""
from __future__ import annotations

import base64
import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-client-token-refused-in-inactive-replica-region"
GROUP = "multi-region-replication"
SERVICES = ["cognito-idp"]

_REGION_GATE = "This operation is not enabled in this region for this User Pool"
_NO_DEVICE = "Device does not exist."


def _refusal(fn):
    """(Code, Message) of the ClientError fn() raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, the call succeeded with keys {sorted(answer)!r}")


def _claims(jwt: str) -> dict:
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _key_policy(account: str) -> str:
    # Both principals must be able to use the key, or CreateUserPool refuses it.
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Owner", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "UserPools", "Effect": "Allow",
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"],
             "Resource": "*"},
        ],
    })


def _retire_key(kms, key_id):
    def undo():
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    return undo


def _replica_status(idp, pool_id, region):
    for rep in idp.list_user_pool_replicas(UserPoolId=pool_id).get("UserPoolReplicas", []):
        if rep["RegionName"] == region:
            return rep["Status"]
    return None


def _await_status(idp, pool_id, region, wanted, budget_s):
    """Poll the replica's status until it is one of ``wanted``; return it."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        status = _replica_status(idp, pool_id, region)
        if status in wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"replica in {region} stayed {status!r}, never one of {sorted(map(str, wanted))}")
        time.sleep(delay)
        # Replicas take minutes to settle; back off so the poll stays a handful of reads.
        delay = min(delay * 1.5, 20.0)


def _remove_replica(idp, pool_id, region):
    """Let a creating replica settle to INACTIVE, delete it once, then wait until the pool lists it no more."""
    def undo():
        if _await_status(idp, pool_id, region, {None, "INACTIVE"}, 900) is not None:
            try:
                idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        _await_status(idp, pool_id, region, {None}, 900)
    return undo


def _remove_pool(idp, pool_id):
    """Delete the pool, backing off while a just-deleted replica is still attached to it."""
    def undo():
        for attempt in range(8):
            try:
                idp.delete_user_pool(UserPoolId=pool_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "InvalidParameterException" or attempt == 7:
                    raise
            time.sleep(min(5 * 2 ** attempt, 60))
    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An inactive replica Region refuses GetClientToken for a client it already serves reads for,
    before checking the secret, while the primary Region keeps issuing tokens to that client.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    idp = ctx.client("cognito-idp")
    # A replica must sit in a second Region; this pair keeps it in a Region the account sweeps.
    second = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    replica_idp = ctx.client("cognito-idp", region=second)
    kms = ctx.client("kms")
    replica_kms = ctx.client("kms", region=second)
    policy = _key_policy(ctx.account)

    key = kms.create_key(
        MultiRegion=True, Policy=policy, Description=ctx.unique_name("sim2real-behav-cip-mrk-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_retire_key(kms, key["KeyId"]))
    kms.replicate_key(KeyId=key["KeyId"], ReplicaRegion=second, Policy=policy,
                      Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])
    ctx.on_cleanup(_retire_key(replica_kms, key["KeyId"]))
    deadline = time.monotonic() + 120
    while True:
        try:
            state = replica_kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
            state = None
        if state == "Enabled":
            break
        assert time.monotonic() < deadline, f"the replica key in {second} stayed {state!r}"
        time.sleep(2)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cip-mrr-"),
        UserPoolTier="ESSENTIALS",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key["Arn"]},
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False, "DeviceOnlyRememberedOnUserPrompt": False},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_remove_pool(idp, pool_id))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"the new pool id ({len(pool_id)} chars) is not the Region name, an underscore and an alphanumeric suffix"
    )

    member = "device-owner"
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS",
                          TemporaryPassword="Tmp#" + secrets.token_hex(10))
    machine = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="machine-caller", GenerateSecret=True,
        ExplicitAuthFlows=["ALLOW_CLIENT_TOKEN_AUTH"],
    )["UserPoolClient"]
    client_id, secret = machine["ClientId"], machine["ClientSecret"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"the new client id ({len(client_id)} chars) is not 1-128 word characters"
    )
    assert re.fullmatch(r"[\w+]{24,64}", secret), (
        f"the new client secret ({len(secret)} chars) is not 24-64 word characters"
    )
    unknown_device = f"{ctx.region}_00000000-0000-0000-0000-000000000000"

    issued = idp.get_client_token(ClientId=client_id, Secret=secret)["ClientAuthenticationResult"]
    assert issued["TokenType"] == "Bearer", f"primary token type was {issued['TokenType']!r}"
    claims = _claims(issued["AccessToken"])
    assert (claims.get("client_id"), claims.get("token_use")) == (client_id, "access"), (
        f"primary token carries client_id/token_use {claims.get('client_id')!r}/{claims.get('token_use')!r}"
    )
    primary_device = _refusal(lambda: idp.admin_get_device(
        UserPoolId=pool_id, Username=member, DeviceKey=unknown_device))
    assert primary_device == ("ResourceNotFoundException", _NO_DEVICE), (
        f"primary AdminGetDevice for an unknown key answered {primary_device!r}"
    )

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=second)
    ctx.on_cleanup(_remove_replica(idp, pool_id, second))
    status = _await_status(idp, pool_id, second, {"INACTIVE", "ACTIVE"}, 900)
    assert status == "INACTIVE", f"a new replica settled as {status!r}, not INACTIVE"

    # The replica serves reads of the same client, so the refusal below is not an unknown client.
    deadline = time.monotonic() + 120
    while True:
        try:
            seen = replica_idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    assert seen["ExplicitAuthFlows"] == ["ALLOW_CLIENT_TOKEN_AUTH"], (
        f"the replica describes the client's flows as {seen.get('ExplicitAuthFlows')!r}"
    )
    replica_device = _refusal(lambda: replica_idp.admin_get_device(
        UserPoolId=pool_id, Username=member, DeviceKey=unknown_device))
    assert replica_device == ("ResourceNotFoundException", _NO_DEVICE), (
        f"the inactive replica answered AdminGetDevice with {replica_device!r}, not the primary's answer"
    )

    refused = _refusal(lambda: replica_idp.get_client_token(ClientId=client_id, Secret=secret))
    assert refused == ("OperationNotEnabledException", _REGION_GATE), (
        f"GetClientToken in the inactive replica answered {refused!r}"
    )
    wrong_secret = _refusal(lambda: replica_idp.get_client_token(ClientId=client_id, Secret="w" * 40))
    assert wrong_secret == ("OperationNotEnabledException", _REGION_GATE), (
        f"a wrong secret in the inactive replica answered {wrong_secret!r}, not the Region refusal"
    )

    again = idp.get_client_token(ClientId=client_id, Secret=secret)["ClientAuthenticationResult"]
    assert _claims(again["AccessToken"]).get("client_id") == client_id, (
        "the primary Region stopped issuing tokens to the client once a replica existed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
