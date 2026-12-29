"""update-user-pool-client-adding-allow-user-auth-beside-srp-opens-choice-sign-in."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-pool-client-adding-allow-user-auth-beside-srp-opens-choice-sign-in"
GROUP = "app-client-auth-flows"
SERVICES = ["cognito-idp"]

# The 3072-bit MODP prime of RFC 3526 / RFC 5054, which user pool SRP runs over with generator 2.
_PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B"
    "302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE6"
    "49286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7D"
    "B3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
    16,
)
_SRP_ONLY = ["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
_SRP_AND_CHOICE = ["ALLOW_USER_SRP_AUTH", "ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
_FLOW_OFF = ("InvalidParameterException", "USER_AUTH flow not enabled for this client")


def _credential() -> str:
    return f"Jm5*{secrets.token_hex(12)}"


def _srp_a() -> str:
    """A fresh client SRP public value g^a mod N, in hex."""
    return format(pow(2, secrets.randbits(256) | 1, _PRIME), "x")


def _rejection(call) -> tuple[str, str]:
    """(code, message) a refused call raises; acceptance raises with the reply's keys."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a reply with keys {sorted(reply)!r}")


def _undo_unless_missing(undo, missing: str):
    def _act() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return _act


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An app client created with ALLOW_USER_SRP_AUTH runs SRP and refuses USER_AUTH; updated to hold
    ALLOW_USER_AUTH beside it, the client reads both back, opens choice sign-in and still runs SRP.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_UpdateUserPoolClient.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-flows-pool-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo_unless_missing(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                                        "ResourceNotFoundException"))
    client_name = ctx.unique_name("sim2real-flows-app-")
    app = idp.create_user_pool_client(
        UserPoolId=pool, ClientName=client_name, ExplicitAuthFlows=_SRP_ONLY,
    )["UserPoolClient"]["ClientId"]

    login, secret = ctx.unique_name("sim2real-flows-u-"), _credential()
    idp.admin_create_user(UserPoolId=pool, Username=login, MessageAction="SUPPRESS",
                          TemporaryPassword=_credential())
    idp.admin_set_user_password(UserPoolId=pool, Username=login, Password=secret, Permanent=True)

    def flows() -> set:
        return set(idp.describe_user_pool_client(UserPoolId=pool, ClientId=app)
                   ["UserPoolClient"].get("ExplicitAuthFlows", []))

    def srp_step() -> dict:
        return idp.initiate_auth(ClientId=app, AuthFlow="USER_SRP_AUTH",
                                 AuthParameters={"USERNAME": login, "SRP_A": _srp_a()})

    def choice_step() -> dict:
        return idp.initiate_auth(ClientId=app, AuthFlow="USER_AUTH", AuthParameters={"USERNAME": login})

    assert flows() == set(_SRP_ONLY), f"created client reads back flows {sorted(flows())!r}"
    first = srp_step()
    assert first.get("ChallengeName") == "PASSWORD_VERIFIER", (
        f"USER_SRP_AUTH on an SRP client should return PASSWORD_VERIFIER, got {first.get('ChallengeName')!r}"
    )
    assert {"SRP_B", "SALT", "SECRET_BLOCK"} <= set(first.get("ChallengeParameters") or {}), (
        f"PASSWORD_VERIFIER lacks SRP parameters: {sorted(first.get('ChallengeParameters') or {})!r}"
    )
    got = _rejection(choice_step)
    assert got == _FLOW_OFF, f"USER_AUTH on an SRP-only client returned {got!r}, expected {_FLOW_OFF!r}"

    idp.update_user_pool_client(UserPoolId=pool, ClientId=app, ClientName=client_name,
                                ExplicitAuthFlows=_SRP_AND_CHOICE)
    after = flows()
    assert after == set(_SRP_AND_CHOICE), f"updated client reads back flows {sorted(after)!r}"

    # A client update may reach the sign-in path a moment after it returns; retry only that refusal.
    opened = None
    for attempt in range(8):
        try:
            opened = choice_step()
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")) != _FLOW_OFF:
                raise
            time.sleep(min(2.0, 0.5 * 2 ** attempt))
    assert opened is not None, "USER_AUTH was still refused after the client gained ALLOW_USER_AUTH"
    assert opened.get("ChallengeName") == "SELECT_CHALLENGE", (
        f"USER_AUTH after the update should return SELECT_CHALLENGE, got {opened.get('ChallengeName')!r}"
    )
    assert {"PASSWORD", "PASSWORD_SRP"} <= set(opened.get("AvailableChallenges") or []), (
        f"choice sign-in offered {opened.get('AvailableChallenges')!r}, expected the password factors"
    )
    chosen = idp.respond_to_auth_challenge(
        ClientId=app, ChallengeName="SELECT_CHALLENGE", Session=opened["Session"],
        ChallengeResponses={"USERNAME": login, "ANSWER": "PASSWORD", "PASSWORD": secret},
    )
    token = (chosen.get("AuthenticationResult") or {}).get("AccessToken")
    assert token, f"choosing PASSWORD issued no tokens: keys={sorted(chosen)!r}"
    assert idp.get_user(AccessToken=token)["Username"] == login, "the access token names another user"

    again = srp_step()
    assert again.get("ChallengeName") == "PASSWORD_VERIFIER", (
        f"USER_SRP_AUTH after adding ALLOW_USER_AUTH should still return PASSWORD_VERIFIER, "
        f"got {again.get('ChallengeName')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
