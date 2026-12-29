"""select-mfa-type-session-answered-through-a-sibling-app-client-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "select-mfa-type-session-answered-through-a-sibling-app-client-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

SIGN_IN_SECRET = "Juniper-Beacon-58!dune"
FICTIONAL_PHONE = "+12065550142"
SENDER_POLICY = "publish-sms-codes"


def _removal(undo, *gone_codes):
    """Run ``undo``; a code in ``gone_codes`` means the resource is already gone, anything else raises."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return run_undo


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered with keys {sorted(answer)!r}")


def _totp(secret, step):
    """RFC 6238 six-digit SHA-1 code of a base32 ``secret`` at 30-second ``step``."""
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, step.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    return f"{(int.from_bytes(mac[offset:offset + 4], 'big') & 0x7FFFFFFF) % 1000000:06d}"


def _claims(jwt):
    """The JSON payload of a compact JWT, read without verifying its signature."""
    part = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _sms_role(ctx, iam, external_id):
    """A role Cognito assumes, with ``external_id``, to publish SMS through SNS."""
    name = ctx.unique_name("sim2real-mfapick-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "cognito-idp.amazonaws.com"},
        "Condition": {"StringEquals": {"sts:ExternalId": external_id}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_removal(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), f"role ARN {arn!r}"
    iam.put_role_policy(RoleName=name, PolicyName=SENDER_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": "*"}],
    }))
    ctx.on_cleanup(_removal(lambda: iam.delete_role_policy(RoleName=name, PolicyName=SENDER_POLICY),
                            "NoSuchEntity"))
    return arn


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A SELECT_MFA_TYPE Session opened on one app client is refused when answered through a sibling
    client of the same pool; on its own client the same choice leads to the TOTP step and tokens.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    external_id = str(uuid.uuid4())
    role_arn = _sms_role(ctx, iam, external_id)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfapick-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_removal(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), f"pool id {pool_id!r}"

    sms = {"SnsCallerArn": role_arn, "ExternalId": external_id, "SnsRegion": ctx.region}
    # Cognito refuses a role it cannot assume yet; a new role's trust takes a moment to apply.
    for attempt in range(8):
        try:
            idp.set_user_pool_mfa_config(
                UserPoolId=pool_id, MfaConfiguration="OPTIONAL",
                SmsMfaConfiguration={"SmsConfiguration": sms},
                SoftwareTokenMfaConfiguration={"Enabled": True},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSmsRoleTrustRelationshipException":
                raise
            time.sleep(min(2 ** attempt, 20))
    else:
        raise AssertionError("the SMS role never became assumable by Cognito")

    def app_client(label):
        made = idp.create_user_pool_client(
            UserPoolId=pool_id, ClientName=ctx.unique_name(f"sim2real-mfapick-{label}-"),
            ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        )["UserPoolClient"]["ClientId"]
        assert re.fullmatch(r"[0-9a-z]{1,128}", made), f"the {label} app client id is {made!r}"
        return made

    home_client = app_client("home")
    sibling_client = app_client("sibling")
    assert home_client != sibling_client, "both app clients were given one id"

    person = ctx.unique_name("mfapick-user-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=person, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "phone_number", "Value": FICTIONAL_PHONE},
                        {"Name": "phone_number_verified", "Value": "true"}],
    )
    ctx.on_cleanup(_removal(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=person),
                            "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=person, Password=SIGN_IN_SECRET,
                                Permanent=True)

    def sign_in():
        return idp.initiate_auth(ClientId=home_client, AuthFlow="USER_PASSWORD_AUTH",
                                 AuthParameters={"USERNAME": person, "PASSWORD": SIGN_IN_SECRET})

    access = sign_in()["AuthenticationResult"]["AccessToken"]
    secret = idp.associate_software_token(AccessToken=access)["SecretCode"]
    enrolled_step = int(time.time()) // 30
    verified = idp.verify_software_token(AccessToken=access, UserCode=_totp(secret, enrolled_step))
    assert verified["Status"] == "SUCCESS", f"VerifySoftwareToken answered {verified['Status']!r}"
    idp.admin_set_user_mfa_preference(
        UserPoolId=pool_id, Username=person,
        SMSMfaSettings={"Enabled": True, "PreferredMfa": False},
        SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": False},
    )

    picking = sign_in()
    assert picking.get("ChallengeName") == "SELECT_MFA_TYPE", (
        f"two enabled MFA methods and no preference opened {picking.get('ChallengeName')!r}"
    )
    got = _refused(lambda: idp.respond_to_auth_challenge(
        ClientId=sibling_client, ChallengeName="SELECT_MFA_TYPE", Session=picking["Session"],
        ChallengeResponses={"USERNAME": person, "ANSWER": "SOFTWARE_TOKEN_MFA"},
    ))
    assert got == ("NotAuthorizedException", "Invalid session for the user."), (
        f"answering the Session through the sibling client gave {got!r}"
    )
    methods = idp.admin_get_user(UserPoolId=pool_id, Username=person).get("UserMFASettingList", [])
    assert sorted(methods) == ["SMS_MFA", "SOFTWARE_TOKEN_MFA"], (
        f"the refused answer changed the user's MFA methods to {methods!r}"
    )

    fresh = sign_in()
    assert fresh.get("ChallengeName") == "SELECT_MFA_TYPE", (
        f"a fresh sign-in on the home client opened {fresh.get('ChallengeName')!r}"
    )
    chosen = idp.respond_to_auth_challenge(
        ClientId=home_client, ChallengeName="SELECT_MFA_TYPE", Session=fresh["Session"],
        ChallengeResponses={"USERNAME": person, "ANSWER": "SOFTWARE_TOKEN_MFA"},
    )
    assert chosen.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"choosing SOFTWARE_TOKEN_MFA on the home client led to {chosen.get('ChallengeName')!r}"
    )
    # The enrolment code is spent; wait for the next 30-second step before answering.
    while int(time.time()) // 30 == enrolled_step:
        time.sleep(1)
    finished = idp.respond_to_auth_challenge(
        ClientId=home_client, ChallengeName="SOFTWARE_TOKEN_MFA", Session=chosen["Session"],
        ChallengeResponses={"USERNAME": person,
                            "SOFTWARE_TOKEN_MFA_CODE": _totp(secret, int(time.time()) // 30)},
    )
    assert "ChallengeName" not in finished, f"the TOTP answer led to {finished.get('ChallengeName')!r}"
    claims = _claims(finished["AuthenticationResult"]["AccessToken"])
    assert claims.get("client_id") == home_client, (
        "the access token names "
        f"{'the sibling client' if claims.get('client_id') == sibling_client else 'neither client'}"
    )
    assert claims.get("username") == person, f"the access token names {claims.get('username')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
