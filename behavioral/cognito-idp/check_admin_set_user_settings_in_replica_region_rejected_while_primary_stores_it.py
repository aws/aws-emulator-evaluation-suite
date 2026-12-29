"""admin-set-user-settings-in-replica-region-rejected-while-primary-stores-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-set-user-settings-in-replica-region-rejected-while-primary-stores-it"
GROUP = "multi-region"
SERVICES = ["cognito-idp"]

_REGION_REFUSAL = "This operation is not enabled in this region for this User Pool"
_SMS_OPTION = [{"DeliveryMedium": "SMS", "AttributeName": "phone_number"}]
_PHONE = "+14255550142"
_POOL_ID_SHAPE = r"[\w-]+_[0-9a-zA-Z]+"
_MRK_ID_SHAPE = r"mrk-[0-9a-f]{32}"


def _refused(call) -> tuple:
    """The (code, message) a refused ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _poll(read, what: str, budget_s: float):
    """First truthy ``read()``; reads at once, backs off from 1 s, raises after ``budget_s``."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"no {what} within {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _key_policy(account: str) -> str:
    """Account administration plus the Cognito principals that encrypt user pool data."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "CognitoUse", "Effect": "Allow",
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"],
             "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        ],
    })


def _schedule_key_deletion(kms, key_id: str):
    def retire() -> None:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            if exc.response["Error"]["Code"] == "KMSInvalidStateException":
                state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
                if state in ("PendingDeletion", "PendingReplicaDeletion"):
                    return
            raise

    return retire


def _key_state(kms, key_id: str):
    try:
        return kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _replica_row(idp, pool_id: str, region: str):
    rows = idp.list_user_pool_replicas(UserPoolId=pool_id)["UserPoolReplicas"]
    return next((r for r in rows if r["RegionName"] == region), None)


def _remove_replica(idp, pool_id: str, region: str):
    """Deactivate and delete the replica, then wait until the primary no longer lists it."""

    def remove() -> None:
        deadline = time.monotonic() + 1500.0
        pause = 1.0
        while True:
            row = _replica_row(idp, pool_id, region)
            if row is None:
                return
            if row["Status"] == "ACTIVE":
                idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
            elif row["Status"] == "INACTIVE":
                try:
                    idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
                except ClientError as exc:
                    # Refused while a status change is still settling; the loop reads again.
                    if exc.response["Error"]["Code"] != "InvalidParameterException":
                        raise
            if time.monotonic() > deadline:
                raise AssertionError(f"the {region} replica was still {row['Status']!r} at the deadline")
            time.sleep(pause)
            pause = min(pause * 2, 15.0)

    return remove


def _remove_pool(idp, pool_id: str):
    """Delete the pool, retrying while a removed replica is still detaching, then wait for it to go."""

    def remove() -> None:
        deadline = time.monotonic() + 300.0
        pause = 1.0
        while True:
            try:
                idp.delete_user_pool(UserPoolId=pool_id)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    break
                if code != "InvalidParameterException" or time.monotonic() > deadline:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 15.0)
        _poll(lambda: _pool_absent(idp, pool_id), "user pool deletion", 300.0)

    return remove


def _pool_absent(idp, pool_id: str) -> bool:
    try:
        idp.describe_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _sms_role(ctx, iam, external_id: str) -> str:
    """A role Cognito assumes with ``external_id`` to send SMS through SNS; deleted after the pool."""
    name = ctx.unique_name("sim2real-behav-uss-sms-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "cognito-idp.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": external_id}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop_role(iam, name))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        "the role ARN does not name this account and the created role"
    )
    iam.put_role_policy(
        RoleName=name, PolicyName="sms-send",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": "*"}],
        }),
    )
    return arn


def _drop_role(iam, name: str):
    def drop() -> None:
        for undo in (lambda: iam.delete_role_policy(RoleName=name, PolicyName="sms-send"),
                     lambda: iam.delete_role(RoleName=name)):
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise

    return drop


def _create_pool(ctx, idp, key_arn: str, role_arn: str, external_id: str) -> str:
    """An Essentials pool with optional SMS MFA; a new role's trust takes a moment to reach Cognito."""
    for attempt in range(10):
        try:
            return idp.create_user_pool(
                PoolName=ctx.unique_name("sim2real-behav-uss-pool-"),
                UserPoolTier="ESSENTIALS",
                DeletionProtection="INACTIVE",
                MfaConfiguration="OPTIONAL",
                SmsConfiguration={"SnsCallerArn": role_arn, "ExternalId": external_id},
                KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
                UserPoolTags={"sim2real": CHECK},
            )["UserPool"]["Id"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSmsRoleTrustRelationshipException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable: the create loop returns or raises")


def _replica_options(remote, pool_id: str, username: str):
    """The user's MFAOptions as the replica Region serves them, or a marker while it is not serving."""
    try:
        return remote.admin_get_user(UserPoolId=pool_id, Username=username).get("MFAOptions")
    except ClientError as exc:
        if exc.response["Error"]["Code"] in (
            "ResourceNotFoundException", "UserNotFoundException", "OperationNotEnabledException",
        ):
            return "not-served"
        raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A secondary replica Region refuses AdminSetUserSettings with OperationNotEnabledException and stores
    nothing; the primary stores the identical SMS MFA option, which then replicates to the secondary.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    # The replica lives in a second swept Region: us-east-1, or us-west-2 when the run is there.
    away = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    idp = ctx.client("cognito-idp")
    remote = ctx.client("cognito-idp", region=away)
    kms = ctx.client("kms")
    kms_away = ctx.client("kms", region=away)

    policy = _key_policy(ctx.account)
    key = kms.create_key(
        MultiRegion=True, Policy=policy,
        Description=ctx.unique_name("sim2real-behav-uss-key-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_schedule_key_deletion(kms, key["KeyId"]))
    assert re.fullmatch(_MRK_ID_SHAPE, key["KeyId"]), "the multi-Region key id is not mrk- and 32 hex digits"
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key['KeyId'])}", key["Arn"]
    ), "the key ARN does not name this Region, this account and the created key id"
    kms.replicate_key(KeyId=key["KeyId"], ReplicaRegion=away, Policy=policy,
                      Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])
    ctx.on_cleanup(_schedule_key_deletion(kms_away, key["KeyId"]))
    _poll(lambda: _key_state(kms_away, key["KeyId"]) == "Enabled", "enabled key replica", 120.0)

    external_id = ctx.unique_name("sim2real-uss-ext-")
    role_arn = _sms_role(ctx, ctx.client("iam"), external_id)
    pool_id = _create_pool(ctx, idp, key["Arn"], role_arn, external_id)
    ctx.on_cleanup(_remove_pool(idp, pool_id))
    assert re.fullmatch(_POOL_ID_SHAPE, pool_id) and pool_id.startswith(f"{ctx.region}_"), (
        f"user pool id {pool_id!r} does not have the <region>_<suffix> form"
    )

    username = ctx.unique_name("sim2real-uss-user-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "phone_number", "Value": _PHONE}],
    )

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=away)
    ctx.on_cleanup(_remove_replica(idp, pool_id, away))
    settled = _poll(
        lambda: (lambda r: r if r and r["Status"] != "CREATING" else None)(
            _replica_row(idp, pool_id, away)),
        "replica past CREATING", 1200.0,
    )
    assert (settled["Status"], settled["Role"]) == ("INACTIVE", "SECONDARY"), (
        f"a new replica settled as {settled['Status']!r}/{settled['Role']!r}, expected INACTIVE/SECONDARY"
    )
    _poll(lambda: _replica_options(remote, pool_id, username) != "not-served", "replicated user", 600.0)

    refusal = _refused(lambda: remote.admin_set_user_settings(
        UserPoolId=pool_id, Username=username, MFAOptions=_SMS_OPTION))
    assert refusal == ("OperationNotEnabledException", _REGION_REFUSAL), (
        f"AdminSetUserSettings in the replica Region answered {refusal!r}"
    )
    left_remote = _replica_options(remote, pool_id, username)
    assert left_remote is None, f"the refused call left MFAOptions {left_remote!r} on the replica"
    left_home = idp.admin_get_user(UserPoolId=pool_id, Username=username).get("MFAOptions")
    assert left_home is None, f"the refused call left MFAOptions {left_home!r} on the primary"

    idp.admin_set_user_settings(UserPoolId=pool_id, Username=username, MFAOptions=_SMS_OPTION)
    stored = idp.admin_get_user(UserPoolId=pool_id, Username=username).get("MFAOptions")
    assert stored == _SMS_OPTION, f"the primary stored MFAOptions {stored!r}, expected {_SMS_OPTION!r}"
    copied = _poll(
        lambda: (lambda o: o if o == _SMS_OPTION else None)(_replica_options(remote, pool_id, username)),
        "the stored MFA option in the replica", 300.0,
    )
    assert copied == _SMS_OPTION, f"the replica serves MFAOptions {copied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
