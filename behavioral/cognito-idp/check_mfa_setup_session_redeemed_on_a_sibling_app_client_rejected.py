"""mfa-setup-session-redeemed-on-a-sibling-app-client-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mfa-setup-session-redeemed-on-a-sibling-app-client-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

PASSPHRASE = "Willow-Canyon-28*ember"
FLOWS = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


def _otp(seed, when):
    """The six-digit TOTP (RFC 6238, SHA-1, 30 s) of base32 ``seed`` at epoch second ``when``."""
    raw = base64.b32decode(seed + "=" * (-len(seed) % 8))
    mac = hmac.new(raw, (int(when) // 30).to_bytes(8, "big"), hashlib.sha1).digest()
    pos = mac[-1] & 0x0F
    return "%06d" % ((int.from_bytes(mac[pos:pos + 4], "big") & 0x7FFFFFFF) % 1000000)


def _refusal(call):
    """The (code, message) a refused call raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(answer)!r}")


def _drop_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An MFA_SETUP session opened through one app client is refused when answered through another
    client of the same pool, and the issuing client then completes the same session with tokens.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-mfa-totp.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mfasib-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _drop_pool(idp, pid))
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="ON",
        SoftwareTokenMfaConfiguration={"Enabled": True},
    )

    issuer = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-mfasib-a-"),
        ExplicitAuthFlows=FLOWS,
    )["UserPoolClient"]["ClientId"]
    sibling = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-mfasib-b-"),
        ExplicitAuthFlows=FLOWS,
    )["UserPoolClient"]["ClientId"]

    member = ctx.unique_name("mfasib-member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=PASSPHRASE,
                                Permanent=True)

    opened = idp.initiate_auth(ClientId=issuer, AuthFlow="USER_PASSWORD_AUTH",
                               AuthParameters={"USERNAME": member, "PASSWORD": PASSPHRASE})
    assert opened.get("ChallengeName") == "MFA_SETUP", (
        f"sign-in on a pool requiring MFA opened {opened.get('ChallengeName')!r}"
    )
    paired = idp.associate_software_token(Session=opened["Session"])
    verified = idp.verify_software_token(
        Session=paired["Session"], UserCode=_otp(paired["SecretCode"], time.time()),
    )
    assert verified["Status"] == "SUCCESS", f"VerifySoftwareToken answered {verified['Status']!r}"
    session = verified["Session"]

    refused = _refusal(lambda: idp.respond_to_auth_challenge(
        ClientId=sibling, ChallengeName="MFA_SETUP", Session=session,
        ChallengeResponses={"USERNAME": member},
    ))
    assert refused == ("NotAuthorizedException", "Invalid session for the user."), (
        f"answering the MFA_SETUP session through a sibling client gave {refused!r}"
    )

    finished = idp.respond_to_auth_challenge(
        ClientId=issuer, ChallengeName="MFA_SETUP", Session=session,
        ChallengeResponses={"USERNAME": member},
    )
    tokens = finished.get("AuthenticationResult") or {}
    assert "AccessToken" in tokens, (
        f"the issuing client's MFA_SETUP answer returned {sorted(finished)!r}"
    )
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == member, "the MFA_SETUP token resolves to a different user"
    again = idp.initiate_auth(ClientId=sibling, AuthFlow="USER_PASSWORD_AUTH",
                              AuthParameters={"USERNAME": member, "PASSWORD": PASSPHRASE})
    assert again.get("ChallengeName") == "SOFTWARE_TOKEN_MFA", (
        f"after setup a sign-in on the sibling client opened {again.get('ChallengeName')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
