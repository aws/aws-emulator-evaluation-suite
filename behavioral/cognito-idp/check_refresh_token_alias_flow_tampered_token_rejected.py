"""refresh-token-alias-flow-tampered-token-rejected."""
from __future__ import annotations

import re
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-token-alias-flow-tampered-token-rejected"
GROUP = "authentication"
SERVICES = ["cognito-idp"]

_POOL_ID_FORM = re.compile(r"[\w-]+_[0-9a-zA-Z]+")
_CLIENT_ID_FORM = re.compile(r"[\w+]{1,128}")
_B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an accepted call raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, returning keys {sorted(answer)!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _altered(token: str) -> str:
    """The token with one character of its ciphertext segment swapped for another base64url one."""
    segments = token.split(".")
    assert len(segments) == 5, f"the refresh token has {len(segments)} segments, not a 5-part JWE"
    body = segments[3]
    mid = len(body) // 2
    swapped = _B64URL[(_B64URL.index(body[mid]) + 17) % len(_B64URL)]
    segments[3] = body[:mid] + swapped + body[mid + 1:]
    return ".".join(segments)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """InitiateAuth AuthFlow REFRESH_TOKEN, the alias of REFRESH_TOKEN_AUTH, renews tokens with a
    genuine refresh token and refuses the same token with one ciphertext character altered.

    Reference: https://docs.aws.amazon.com/cognito/latest/APIReference/API_InitiateAuth.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-refresh-token.html
    """
    idp = ctx.client("cognito-idp")
    pool_name = ctx.unique_name("sim2real-rtalias-")
    pool_id = idp.create_user_pool(
        PoolName=pool_name, UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    assert _POOL_ID_FORM.fullmatch(pool_id), f"the user pool id has an unexpected form: {pool_id!r}"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=pool_name, GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert _CLIENT_ID_FORM.fullmatch(client_id), "the app client id is outside its modelled form"

    username = ctx.unique_name("sim2real-rt-user-").lower()
    password = "Ra1!" + secrets.token_urlsafe(16)
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)

    signed_in = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    refresh = signed_in.get("RefreshToken", "")
    assert refresh.count(".") == 4, "password sign-in returned no 5-part refresh token"

    renewed = idp.initiate_auth(
        ClientId=client_id, AuthFlow="REFRESH_TOKEN", AuthParameters={"REFRESH_TOKEN": refresh},
    )["AuthenticationResult"]
    assert "RefreshToken" not in renewed, "the REFRESH_TOKEN flow re-issued a refresh token"
    me = idp.get_user(AccessToken=renewed["AccessToken"])["Username"]
    assert me == username, f"the renewed access token resolves to {me!r}, not {username!r}"

    tampered = _altered(refresh)
    assert tampered != refresh, "the altered token equals the genuine one"
    got = _refusal(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="REFRESH_TOKEN", AuthParameters={"REFRESH_TOKEN": tampered},
    ))
    assert got == ("NotAuthorizedException", "Invalid Refresh Token"), (
        f"the REFRESH_TOKEN flow with an altered refresh token gave {got!r}"
    )

    again = idp.initiate_auth(
        ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH", AuthParameters={"REFRESH_TOKEN": refresh},
    )["AuthenticationResult"]
    me_again = idp.get_user(AccessToken=again["AccessToken"])["Username"]
    assert me_again == username, (
        f"after the refusal the genuine token renews to {me_again!r}, not {username!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
