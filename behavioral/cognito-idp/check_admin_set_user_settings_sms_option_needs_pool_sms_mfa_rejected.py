"""admin-set-user-settings-sms-option-needs-pool-sms-mfa-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-set-user-settings-sms-option-needs-pool-sms-mfa-rejected"
GROUP = "mfa-settings"
SERVICES = ["cognito-idp"]

_SMS_OPTION = [{"DeliveryMedium": "SMS", "AttributeName": "phone_number"}]
_MFA_OFF = "Cannot change the MFA setting when the user pool MFA is off."


def _refusal(call):
    """(code, message) of the ClientError call() raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(delete, *missing_codes):
    """Cleanup that runs delete() and tolerates only the resource's own not-found codes."""

    def _do():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return _do


def _drop_role(iam, role):
    iam.delete_role_policy(RoleName=role, PolicyName="publish-sms")
    iam.delete_role(RoleName=role)


def _sms_role(ctx, iam, external_id):
    """A role cognito-idp may assume, with this ExternalId, to publish SMS through SNS."""
    role = ctx.unique_name("sim2real-mfa-sms-")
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
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="publish-sms",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": "*"}],
        }),
    )
    return arn


def _enable_sms_mfa(idp, pool_id, role_arn, external_id):
    """Turn on optional SMS MFA; the new role's trust takes a few seconds to reach Cognito."""
    sms = {"SnsCallerArn": role_arn, "ExternalId": external_id}
    for attempt in range(10):
        try:
            idp.set_user_pool_mfa_config(
                UserPoolId=pool_id,
                SmsMfaConfiguration={"SmsConfiguration": sms},
                MfaConfiguration="OPTIONAL",
            )
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InvalidSmsRoleTrustRelationshipException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminSetUserSettings refuses an SMS MFA option while the pool's MFA is OFF and records
    nothing; once the pool turns on optional SMS MFA the identical call is stored on the user."""
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    # The role outlives the pool that names it: its cleanup runs after the pool's.
    external_id = ctx.unique_name("sim2real-ext-")
    role_arn = _sms_role(ctx, iam, external_id)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfa-opt-"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    user = ctx.unique_name("sim2real-mfa-user-")
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=user,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "phone_number", "Value": "+12065550142"}],
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
            "UserNotFoundException", "ResourceNotFoundException",
        )
    )

    def set_sms_option():
        return idp.admin_set_user_settings(UserPoolId=pool_id, Username=user, MFAOptions=_SMS_OPTION)

    refused = _refusal(set_sms_option)
    assert refused == ("InvalidParameterException", _MFA_OFF), (
        f"an SMS MFA option on a pool whose MFA is OFF answered {refused!r}"
    )

    before = idp.admin_get_user(UserPoolId=pool_id, Username=user)
    assert "MFAOptions" not in before, (
        f"the refused call still left MFA options on the user: {before.get('MFAOptions')!r}"
    )
    mfa = idp.get_user_pool_mfa_config(UserPoolId=pool_id)
    assert mfa["MfaConfiguration"] == "OFF", (
        f"a new pool reported MFA {mfa['MfaConfiguration']!r}, expected 'OFF'"
    )

    _enable_sms_mfa(idp, pool_id, role_arn, external_id)

    set_sms_option()
    after = idp.admin_get_user(UserPoolId=pool_id, Username=user)
    assert after.get("MFAOptions") == _SMS_OPTION, (
        f"after SMS MFA was configured the identical call stored {after.get('MFAOptions')!r}, "
        f"expected {_SMS_OPTION!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
