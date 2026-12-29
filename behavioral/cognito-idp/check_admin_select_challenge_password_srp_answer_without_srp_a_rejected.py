"""admin-select-challenge-password-srp-answer-without-srp-a-rejected."""
from __future__ import annotations

import re
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-select-challenge-password-srp-answer-without-srp-a-rejected"
GROUP = "choice-based-sign-in"
SERVICES = ["cognito-idp"]

# RFC 3526 group 15 (3072-bit MODP), the group the user pool SRP exchange runs in.
_N = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
    16,
)
_G = 2
_POOL_ID = re.compile(r"[\w-]+_[0-9a-zA-Z]+")
_CLIENT_ID = re.compile(r"[\w+]+")
_PASSWORD = "Srp-Omits-A-4!zr"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises with what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the answer was expected to be refused but succeeded: {sorted(answer)!r}")


def _select(idp, pool_id, client_id, username) -> str:
    """Open USER_AUTH with only USERNAME; the SELECT_CHALLENGE session that offers PASSWORD_SRP."""
    opened = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="USER_AUTH",
        AuthParameters={"USERNAME": username},
    )
    assert opened.get("ChallengeName") == "SELECT_CHALLENGE", (
        f"USER_AUTH with only USERNAME answered {opened.get('ChallengeName')!r}"
    )
    assert "PASSWORD_SRP" in (opened.get("AvailableChallenges") or []), (
        f"AvailableChallenges {opened.get('AvailableChallenges')!r} lacks PASSWORD_SRP"
    )
    return opened["Session"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Picking PASSWORD_SRP at SELECT_CHALLENGE through the admin API without SRP_A is refused
    and opens no PASSWORD_VERIFIER; the same answer carrying SRP_A advances to it.

    Reference: https://docs.aws.amazon.com/cognito/latest/APIReference/API_AdminRespondToAuthChallenge.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-adm-srpnoa-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    assert _POOL_ID.fullmatch(pool_id), f"user pool id {pool_id!r} is outside the modelled pattern"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="admin-choice-no-a",
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert _CLIENT_ID.fullmatch(client_id), "the app client id is outside the modelled pattern"

    username = "srp-omits-a"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)

    got = _refused(lambda: idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="SELECT_CHALLENGE",
        Session=_select(idp, pool_id, client_id, username),
        ChallengeResponses={"USERNAME": username, "ANSWER": "PASSWORD_SRP"},
    ))
    expected = ("InvalidParameterException", "Missing required parameter SRP_A")
    assert got == expected, f"PASSWORD_SRP without SRP_A answered {got!r}, expected {expected!r}"

    a = secrets.randbits(256) | 1
    step = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="SELECT_CHALLENGE",
        Session=_select(idp, pool_id, client_id, username),
        ChallengeResponses={"USERNAME": username, "ANSWER": "PASSWORD_SRP",
                            "SRP_A": format(pow(_G, a, _N), "x")},
    )
    assert step.get("ChallengeName") == "PASSWORD_VERIFIER", (
        f"PASSWORD_SRP with SRP_A led to {step.get('ChallengeName')!r}, not PASSWORD_VERIFIER"
    )
    params = step["ChallengeParameters"]
    assert params.get("USER_ID_FOR_SRP") == username, "PASSWORD_VERIFIER names another user"
    assert int(params["SRP_B"], 16) % _N != 0, "SRP_B is zero modulo N, which the protocol forbids"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
