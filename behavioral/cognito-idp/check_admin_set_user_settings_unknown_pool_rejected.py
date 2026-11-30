"""admin-set-user-settings-unknown-pool-rejected."""
from __future__ import annotations

import json
import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-set-user-settings-unknown-pool-rejected"
GROUP = "error-semantics"
SERVICES = ["cognito-idp"]

_SMS_OPTION = [{"DeliveryMedium": "SMS", "AttributeName": "phone_number"}]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _sms_role(ctx, iam, external_id: str) -> str:
    """A role Cognito may assume, with this external id, to publish SMS; deleted after the pool."""
    name = ctx.unique_name("sim2real-behav-usrset-sms-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cognito-idp.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": external_id}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "admin-set-user-settings-unknown-pool-rejected"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    publish = {"Version": "2012-10-17",
               "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="sms-publish", PolicyDocument=json.dumps(publish))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="sms-publish"))
    return arn


def _create_pool(idp, name: str, sms: dict) -> str:
    """CreateUserPool with SMS MFA, retried while the new role's trust has not propagated."""
    pending = ("InvalidSmsRoleTrustRelationshipException", "InvalidSmsRoleAccessPolicyException")
    for attempt in range(8):
        try:
            return idp.create_user_pool(
                PoolName=name, MfaConfiguration="OPTIONAL", SmsConfiguration=sms,
                UserPoolTags={"sim2real": "admin-set-user-settings-unknown-pool-rejected"},
            )["UserPool"]["Id"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in pending or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _mfa_options(idp, pool: str, user: str) -> list:
    return idp.admin_get_user(UserPoolId=pool, Username=user).get("MFAOptions", [])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminSetUserSettings naming a well-formed user pool id that does not exist is refused with
    ResourceNotFoundException, while the same settings for the same username apply in a live pool.
    """
    idp = ctx.client("cognito-idp")
    external_id = secrets.token_hex(12)
    role_arn = _sms_role(ctx, ctx.client("iam"), external_id)
    pool = _create_pool(
        idp, ctx.unique_name("sim2real-behav-usrset-"),
        {"SnsCallerArn": role_arn, "ExternalId": external_id},
    )

    def drop_pool() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        # the role is removed only once the pool that uses it reads as gone
        for _ in range(10):
            try:
                idp.describe_user_pool(UserPoolId=pool)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError(f"user pool still readable after its delete: {pool!r}")

    ctx.on_cleanup(drop_pool)
    pool_form = rf"{re.escape(ctx.region)}_[A-Za-z0-9]+"
    shape = re.sub(r"[A-Za-z0-9]", "x", pool) if isinstance(pool, str) else type(pool).__name__
    assert isinstance(pool, str) and re.fullmatch(pool_form, pool), (
        f"CreateUserPool returned a pool id shaped {shape!r}, not <region>_<alphanumeric>"
    )

    user = "settings-subject"
    idp.admin_create_user(
        UserPoolId=pool, Username=user, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "phone_number", "Value": "+12065550147"}],
    )
    assert _mfa_options(idp, pool, user) == [], "a new user already carried MFA options"

    idp.admin_set_user_settings(UserPoolId=pool, Username=user, MFAOptions=_SMS_OPTION)
    applied = _mfa_options(idp, pool, user)
    assert applied == _SMS_OPTION, f"the live pool's user read back MFA options {applied!r}"

    region_part, suffix = pool.split("_", 1)
    alphabet = string.ascii_letters + string.digits
    absent = suffix
    while absent == suffix:
        absent = "".join(secrets.choice(alphabet) for _ in range(len(suffix)))
    absent_pool = f"{region_part}_{absent}"

    code, message = _refusal(
        lambda: idp.admin_set_user_settings(UserPoolId=absent_pool, Username=user, MFAOptions=[])
    )
    assert code == "ResourceNotFoundException", f"an unknown user pool gave {code!r}: {message!r}"
    assert isinstance(message, str) and message.startswith("User pool ") and message.endswith(
        " does not exist."
    ), f"ResourceNotFoundException carried message {message!r}"

    kept = _mfa_options(idp, pool, user)
    assert kept == _SMS_OPTION, f"the refused call changed the live user's MFA options to {kept!r}"

    idp.admin_set_user_settings(UserPoolId=pool, Username=user, MFAOptions=[])
    cleared = _mfa_options(idp, pool, user)
    assert cleared == [], f"clearing in the live pool left MFA options {cleared!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
