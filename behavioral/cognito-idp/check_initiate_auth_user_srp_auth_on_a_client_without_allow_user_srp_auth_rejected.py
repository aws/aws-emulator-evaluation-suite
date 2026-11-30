"""initiate-auth-user-srp-auth-on-a-client-without-allow-user-srp-auth-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "initiate-auth-user-srp-auth-on-a-client-without-allow-user-srp-auth-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

# The 3072-bit SRP group (RFC 5054) with generator 2 that user pool SRP sign-in uses.
GROUP_PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
    "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
    16,
)

PASSPHRASE = "Hw4!kQz8-Nt3rYb@"
PLAIN_ONLY = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
PLAIN_AND_SRP = PLAIN_ONLY + ["ALLOW_USER_SRP_AUTH"]


def _public_ephemeral() -> str:
    """A client SRP_A value, g^a mod N in hex, for a fresh private a."""
    return format(pow(2, secrets.randbits(256) | 1, GROUP_PRIME), "x")


def _refusal(fn):
    """(code, message, response) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message"), exc.response
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _quiet_missing(undo):
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return call


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """USER_SRP_AUTH on an app client that omits ALLOW_USER_SRP_AUTH is refused before any
    PASSWORD_VERIFIER challenge is issued, while plain-password sign-in on that client works and,
    once the flow is allowed, the identical request yields the challenge for that user.
    """
    idp = ctx.client("cognito-idp")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-srp-gate-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": "srp-flow-gate"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_quiet_missing(lambda: idp.delete_user_pool(UserPoolId=pool)))

    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name("sim2real-srp-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=list(PLAIN_ONLY),
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_quiet_missing(lambda: idp.delete_user_pool_client(UserPoolId=pool, ClientId=app)))

    member = ctx.unique_name("sim2real-srp-user-")
    idp.admin_create_user(UserPoolId=pool, Username=member, MessageAction="SUPPRESS")
    ctx.on_cleanup(_quiet_missing(lambda: idp.admin_delete_user(UserPoolId=pool, Username=member)))
    idp.admin_set_user_password(UserPoolId=pool, Username=member, Password=PASSPHRASE, Permanent=True)

    plain = idp.initiate_auth(
        ClientId=app,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": PASSPHRASE},
    )
    token = plain.get("AuthenticationResult", {}).get("AccessToken")
    assert token, f"USER_PASSWORD_AUTH on the client issued no access token: {sorted(plain)!r}"
    assert idp.get_user(AccessToken=token)["Username"] == member, "the access token names another user"

    srp_a = _public_ephemeral()

    def srp_start():
        return idp.initiate_auth(
            ClientId=app, AuthFlow="USER_SRP_AUTH", AuthParameters={"USERNAME": member, "SRP_A": srp_a}
        )

    code, message, response = _refusal(srp_start)
    assert (code, message) == ("InvalidParameterException", "USER_SRP_AUTH is not enabled for the client."), (
        f"USER_SRP_AUTH on a client without ALLOW_USER_SRP_AUTH answered {code!r}: {message!r}"
    )
    assert "ChallengeName" not in response and "Session" not in response, (
        f"the refused USER_SRP_AUTH still opened a challenge: {sorted(response)!r}"
    )

    idp.update_user_pool_client(UserPoolId=pool, ClientId=app, ExplicitAuthFlows=list(PLAIN_AND_SRP))
    allowed = idp.describe_user_pool_client(UserPoolId=pool, ClientId=app)["UserPoolClient"][
        "ExplicitAuthFlows"
    ]
    assert sorted(allowed) == sorted(PLAIN_AND_SRP), f"the client now allows {sorted(allowed)!r}"

    started = srp_start()
    assert started.get("ChallengeName") == "PASSWORD_VERIFIER", (
        f"USER_SRP_AUTH on a client that allows it answered {started.get('ChallengeName')!r}"
    )
    params = started.get("ChallengeParameters", {})
    assert {"SALT", "SRP_B", "SECRET_BLOCK", "USER_ID_FOR_SRP"} <= set(params), (
        f"the PASSWORD_VERIFIER challenge carried parameters {sorted(params)!r}"
    )
    assert params["USER_ID_FOR_SRP"] == member, (
        f"the challenge was opened for {params['USER_ID_FOR_SRP']!r}, not the signing-in user"
    )
    server_b = int(params["SRP_B"], 16)
    assert server_b % GROUP_PRIME != 0, "the server's SRP_B is zero modulo the group prime"
    assert "AuthenticationResult" not in started, "tokens were issued before the password proof"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
