"""select-mfa-type-unoffered-email-answer-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "select-mfa-type-unoffered-email-answer-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

PASSPHRASE = "Granite-Harbor-41&wave"
TEST_PHONE = "+12065550117"
ROLE_POLICY = "cognito-sms-sender"


def _code_for(secret_b32, counter):
    """Six-digit RFC 6238 code of a base32 secret at one 30-second counter."""
    padded = secret_b32 + "=" * ((8 - len(secret_b32) % 8) % 8)
    digest = hmac.new(base64.b32decode(padded), counter.to_bytes(8, "big"), hashlib.sha1).digest()
    start = digest[19] & 0x0F
    value = int.from_bytes(digest[start:start + 4], "big") & 0x7FFFFFFF
    return str(value % 1000000).zfill(6)


def _refusal(call):
    """The (code, message) a refused call raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(answer)!r}")


def _gone(call, missing):
    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise
    return undo


def _sender_role(ctx, iam, external_id):
    """An IAM role that Cognito assumes with ``external_id`` to send SMS through SNS."""
    role = ctx.unique_name("sim2real-selmfa-sms-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "cognito-idp.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"sts:ExternalId": external_id,
                                       "aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=ROLE_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": "*"}],
    }))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName=ROLE_POLICY),
                         "NoSuchEntity"))
    return arn


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A SELECT_MFA_TYPE answer naming EMAIL_OTP, which MFAS_CAN_CHOOSE does not offer, is refused
    without tokens, and the offered SOFTWARE_TOKEN_MFA answer then moves on to the TOTP challenge.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    external_id = str(uuid.uuid4())
    role_arn = _sender_role(ctx, iam, external_id)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-selmfa-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))

    # A freshly created role is not assumable by Cognito at once; retry only that refusal.
    sms_config = {"SnsCallerArn": role_arn, "ExternalId": external_id, "SnsRegion": ctx.region}
    for attempt in range(9):
        try:
            idp.set_user_pool_mfa_config(
                UserPoolId=pool_id, MfaConfiguration="OPTIONAL",
                SmsMfaConfiguration={"SmsConfiguration": sms_config},
                SoftwareTokenMfaConfiguration={"Enabled": True},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSmsRoleTrustRelationshipException":
                raise
            time.sleep(min(1.5 * 2 ** attempt, 20))
    else:
        raise AssertionError("Cognito could not assume the SMS role within the retry budget")

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-selmfa-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    member = ctx.unique_name("selmfa-member-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "phone_number", "Value": TEST_PHONE},
                        {"Name": "phone_number_verified", "Value": "true"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=PASSPHRASE,
                                Permanent=True)

    def password_sign_in():
        return idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                                 AuthParameters={"USERNAME": member, "PASSWORD": PASSPHRASE})

    first_access = password_sign_in()["AuthenticationResult"]["AccessToken"]
    secret = idp.associate_software_token(AccessToken=first_access)["SecretCode"]
    enrolled = idp.verify_software_token(
        AccessToken=first_access, UserCode=_code_for(secret, int(time.time()) // 30),
    )
    assert enrolled["Status"] == "SUCCESS", f"enrolling the TOTP key answered {enrolled!r}"
    idp.admin_set_user_mfa_preference(
        UserPoolId=pool_id, Username=member,
        SMSMfaSettings={"Enabled": True, "PreferredMfa": False},
        SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": False},
    )

    challenge = password_sign_in()
    assert challenge.get("ChallengeName") == "SELECT_MFA_TYPE", (
        f"two enabled MFA methods with none preferred opened {challenge.get('ChallengeName')!r}"
    )
    choices = sorted(json.loads(challenge["ChallengeParameters"]["MFAS_CAN_CHOOSE"]))
    assert choices == ["SMS_MFA", "SOFTWARE_TOKEN_MFA"], f"MFAS_CAN_CHOOSE was {choices!r}"

    refused = _refusal(lambda: idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SELECT_MFA_TYPE", Session=challenge["Session"],
        ChallengeResponses={"USERNAME": member, "ANSWER": "EMAIL_OTP"},
    ))
    # AWS spells the message with three n's.
    assert refused == ("NotAuthorizedException", "The chosen MFA method cannnot be triggered."), (
        f"answering SELECT_MFA_TYPE with an unoffered EMAIL_OTP gave {refused!r}"
    )

    methods = sorted(idp.admin_get_user(UserPoolId=pool_id, Username=member)
                     .get("UserMFASettingList", []))
    assert methods == ["SMS_MFA", "SOFTWARE_TOKEN_MFA"], (
        f"the refused answer changed the user's MFA methods to {methods!r}"
    )

    retry = password_sign_in()
    assert retry.get("ChallengeName") == "SELECT_MFA_TYPE", (
        f"a fresh sign-in opened {retry.get('ChallengeName')!r}"
    )
    chosen = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SELECT_MFA_TYPE", Session=retry["Session"],
        ChallengeResponses={"USERNAME": member, "ANSWER": "SOFTWARE_TOKEN_MFA"},
    )
    assert chosen.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"the offered SOFTWARE_TOKEN_MFA answer led to {chosen.get('ChallengeName')!r}"
    )
    assert "AuthenticationResult" not in chosen, "tokens were issued before the TOTP code"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
