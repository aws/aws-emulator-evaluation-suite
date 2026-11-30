"""select-mfa-type-software-token-answer-completes-with-tokens."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "select-mfa-type-software-token-answer-completes-with-tokens"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

SECRET = "Copper-Meadow-52%tide"
PHONE = "+12065550142"
FLOWS = ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_PASSWORD_AUTH"]


def _totp(seed: str, step: int) -> str:
    """RFC 6238 six-digit code of base32 ``seed`` for 30-second time step ``step``."""
    key = base64.b32decode(seed + "=" * (-len(seed) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    number = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def _step() -> int:
    return int(time.time()) // 30


def _sms_role(ctx, iam, external_id):
    """A role Cognito may assume, with this ExternalId, to publish SMS through SNS."""
    name = ctx.unique_name("sim2real-mfa-sms-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cognito-idp.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": external_id,
                                           "aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    iam.put_role_policy(
        RoleName=name, PolicyName="publish-sms",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sns:Publish", "Resource": "*"}]}),
    )
    return arn


def _drop_role(iam, name):
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="publish-sms")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _drop_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _configure_mfa(idp, pool_id, sms):
    """Turn on optional SMS and TOTP MFA, waiting out the new role's IAM propagation."""
    for attempt in range(8):
        try:
            return idp.set_user_pool_mfa_config(
                UserPoolId=pool_id, MfaConfiguration="OPTIONAL",
                SmsMfaConfiguration={"SmsConfiguration": sms},
                SoftwareTokenMfaConfiguration={"Enabled": True},
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSmsRoleTrustRelationshipException":
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the SMS role never became assumable by Cognito")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A user with both SMS and TOTP MFA enabled and neither preferred gets SELECT_MFA_TYPE; answering
    SOFTWARE_TOKEN_MFA leads to the TOTP challenge, and a valid code completes sign-in with tokens.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    external_id = str(uuid.uuid4())
    role_arn = _sms_role(ctx, iam, external_id)
    sms = {"SnsCallerArn": role_arn, "ExternalId": external_id, "SnsRegion": ctx.region}

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfasel-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _drop_pool(idp, pid))
    _configure_mfa(idp, pool_id, sms)

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-mfasel-app-"),
        ExplicitAuthFlows=FLOWS,
    )["UserPoolClient"]["ClientId"]
    user = ctx.unique_name("mfasel-user-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "phone_number", "Value": PHONE},
                        {"Name": "phone_number_verified", "Value": "true"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=SECRET, Permanent=True)

    def sign_in():
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": SECRET},
        )

    before = sign_in()["AuthenticationResult"]["AccessToken"]
    seed = idp.associate_software_token(AccessToken=before)["SecretCode"]
    used_step = _step()
    verified = idp.verify_software_token(
        AccessToken=before, UserCode=_totp(seed, used_step), FriendlyDeviceName="authenticator"
    )
    assert verified["Status"] == "SUCCESS", f"VerifySoftwareToken answered {verified['Status']!r}"
    idp.admin_set_user_mfa_preference(
        UserPoolId=pool_id, Username=user,
        SMSMfaSettings={"Enabled": True, "PreferredMfa": False},
        SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": False},
    )
    profile = idp.admin_get_user(UserPoolId=pool_id, Username=user)
    enabled = sorted(profile.get("UserMFASettingList", []))
    assert enabled == ["SMS_MFA", "SOFTWARE_TOKEN_MFA"], f"the user has MFA methods {enabled!r}"
    assert "PreferredMfaSetting" not in profile, (
        f"the user still prefers {profile.get('PreferredMfaSetting')!r}"
    )

    opened = sign_in()
    assert opened.get("ChallengeName") == "SELECT_MFA_TYPE", (
        f"sign-in with two MFA methods opened {opened.get('ChallengeName')!r}"
    )
    assert "AuthenticationResult" not in opened, "tokens were issued before MFA was chosen"
    offered = sorted(json.loads(opened["ChallengeParameters"]["MFAS_CAN_CHOOSE"]))
    assert offered == ["SMS_MFA", "SOFTWARE_TOKEN_MFA"], f"SELECT_MFA_TYPE offered {offered!r}"

    chosen = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SELECT_MFA_TYPE", Session=opened["Session"],
        ChallengeResponses={"USERNAME": user, "ANSWER": "SOFTWARE_TOKEN_MFA"},
    )
    assert chosen.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"choosing SOFTWARE_TOKEN_MFA led to {chosen.get('ChallengeName')!r}"
    )

    # A TOTP code is accepted once; wait for the step after the one VerifySoftwareToken used.
    deadline = time.monotonic() + 40
    while True:
        fresh_step = _step()
        if fresh_step != used_step:
            break
        assert time.monotonic() < deadline, "the TOTP time step never advanced"
        time.sleep(1)
    done = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SOFTWARE_TOKEN_MFA", Session=chosen["Session"],
        ChallengeResponses={"USERNAME": user, "SOFTWARE_TOKEN_MFA_CODE": _totp(seed, fresh_step)},
    )
    result = done.get("AuthenticationResult")
    assert result, f"the TOTP answer returned {sorted(done)!r} instead of tokens"
    me = idp.get_user(AccessToken=result["AccessToken"])
    assert me["Username"] == user, "the MFA sign-in token resolves to a different user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
