"""admin-initiate-auth-mfa-required-without-phone-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-initiate-auth-mfa-required-without-phone-rejected"
GROUP = "mfa"
SERVICES = ["cognito-idp"]

_TAG = {"sim2real": "admin-initiate-auth-mfa-required-without-phone-rejected"}
_PASSWORD = "Hn4$wQ8z!Rk2pLe7"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sms_role(ctx, external_id):
    """A role Cognito may assume, with this external id, to publish SMS through SNS."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sms-")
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
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="publish-sms", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": "*"}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name,
                                                            PolicyName="publish-sms"),
                             "NoSuchEntity"))
    return arn


def _create_pool(ctx, idp, sms):
    """Create the pool, retrying while the new role is not yet assumable by Cognito."""
    last = None
    for attempt in range(8):
        try:
            return idp.create_user_pool(
                PoolName=ctx.unique_name("sim2real-mfa-"), MfaConfiguration="ON",
                SmsConfiguration=sms, UserPoolTags=_TAG,
            )["UserPool"]["Id"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidSmsRoleTrustRelationshipException",
                                                     "InvalidSmsRoleAccessPolicyException"):
                raise
            last = exc
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"the SMS role never became usable for the pool: {last!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """With MFA required and SMS the only factor, sign-in of a user with no phone number is
    refused with MFAMethodNotFoundException; once MFA is optional the same sign-in issues tokens."""
    idp = ctx.client("cognito-idp")
    external_id = str(uuid.uuid4())
    sms = {"SnsCallerArn": _sms_role(ctx, external_id), "ExternalId": external_id,
           "SnsRegion": ctx.region}

    pool_id = _create_pool(ctx, idp, sms)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-mfa-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("sim2real-u-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    names = sorted(a["Name"] for a in user["UserAttributes"])
    assert "phone_number" not in names, f"the user unexpectedly has a phone number: {names!r}"

    def sign_in():
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
        )

    mfa = idp.get_user_pool_mfa_config(UserPoolId=pool_id)
    assert mfa["MfaConfiguration"] == "ON", f"the pool's MFA reads {mfa['MfaConfiguration']!r}"
    got = _refusal(sign_in)
    expected = ("MFAMethodNotFoundException", "No MFA mechanism registered in the account.")
    assert got == expected, f"sign-in with MFA required and no phone answered {got!r}"

    idp.set_user_pool_mfa_config(UserPoolId=pool_id, MfaConfiguration="OPTIONAL",
                                 SmsMfaConfiguration={"SmsConfiguration": sms})
    mfa = idp.get_user_pool_mfa_config(UserPoolId=pool_id)
    assert mfa["MfaConfiguration"] == "OPTIONAL", (
        f"the pool's MFA reads {mfa['MfaConfiguration']!r} after making it optional")
    answer = sign_in()
    assert "ChallengeName" not in answer, f"optional MFA still challenged: {answer!r}"
    access = answer["AuthenticationResult"]["AccessToken"]
    me = idp.get_user(AccessToken=access)
    assert me["Username"] == username, f"the issued token belongs to {me['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
