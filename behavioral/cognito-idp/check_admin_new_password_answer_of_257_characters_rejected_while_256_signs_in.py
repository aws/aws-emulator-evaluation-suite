"""admin-new-password-answer-of-257-characters-rejected-while-256-signs-in."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-new-password-answer-of-257-characters-rejected-while-256-signs-in"
GROUP = "limits"
SERVICES = ["cognito-idp"]

LIMIT = 256
FLOWS = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
ISSUED = "Admin-Issued-7?"
REFUSED_LOGIN = ("NotAuthorizedException", "Incorrect username or password.")
OVER = ("InvalidParameterException", "Invalid attributes given, new password is too long")


def _password_of(length: int) -> str:
    """``length`` characters mixing the four classes the default password policy requires."""
    pattern = "cZ0]eT5["
    return "Pm2_" + "".join(pattern[i % len(pattern)] for i in range(length - 4))


def _client_error(fn):
    """The (code, message) ``fn`` is refused with; raises when ``fn`` succeeds instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned keys {sorted(out)!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """AdminRespondToAuthChallenge refuses a 257-character NEW_PASSWORD with InvalidParameterException,
    keeping the issued password and the user's state; 256 characters complete the challenge and sign in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    cip = ctx.client("cognito-idp")
    pool = cip.create_user_pool(
        PoolName=ctx.unique_name("sim2real-anpr-len-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool: cip.delete_user_pool(UserPoolId=p), "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool), (
        f"CreateUserPool returned an Id of {len(pool)} chars, not <region>_<alphanumerics>"
    )
    app = cip.create_user_pool_client(
        UserPoolId=pool, ClientName=ctx.unique_name("sim2real-anpr-app-"), ExplicitAuthFlows=FLOWS,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(lambda p=pool, a=app: cip.delete_user_pool_client(UserPoolId=p, ClientId=a),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[\w+]{1,128}", app), (
        f"CreateUserPoolClient returned a ClientId of {len(app)} chars off [\\w+]+"
    )

    name = ctx.unique_name("sim2real-u-")
    cip.admin_create_user(UserPoolId=pool, Username=name, TemporaryPassword=ISSUED, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(lambda p=pool, n=name: cip.admin_delete_user(UserPoolId=p, Username=n),
                             "UserNotFoundException", "ResourceNotFoundException"))

    def sign_in(password):
        return cip.admin_initiate_auth(
            UserPoolId=pool, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": password},
        )

    def session_of(opened) -> str:
        """The challenge Session, a string of 20 to 4096 characters."""
        token = opened.get("Session")
        assert isinstance(token, str) and 20 <= len(token) <= 4096, (
            f"the NEW_PASSWORD_REQUIRED challenge carried a Session of type {type(token).__name__}"
        )
        return token

    longest, too_long = _password_of(LIMIT), _password_of(LIMIT + 1)
    assert (len(longest), len(too_long)) == (LIMIT, LIMIT + 1), "password lengths were built wrong"

    first = sign_in(ISSUED)
    assert first.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"the issued password opened {first.get('ChallengeName')!r}, expected NEW_PASSWORD_REQUIRED"
    )
    got = _client_error(lambda: cip.admin_respond_to_auth_challenge(
        UserPoolId=pool, ClientId=app, ChallengeName="NEW_PASSWORD_REQUIRED", Session=session_of(first),
        ChallengeResponses={"USERNAME": name, "NEW_PASSWORD": too_long},
    ))
    assert got == OVER, f"a 257-character NEW_PASSWORD gave {got!r}, expected {OVER!r}"
    state = cip.admin_get_user(UserPoolId=pool, Username=name)["UserStatus"]
    assert state == "FORCE_CHANGE_PASSWORD", f"the refused answer moved the user to {state!r}"

    second = sign_in(ISSUED)
    assert second.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"after the refusal the issued password opened {second.get('ChallengeName')!r}"
    )
    done = cip.admin_respond_to_auth_challenge(
        UserPoolId=pool, ClientId=app, ChallengeName="NEW_PASSWORD_REQUIRED", Session=session_of(second),
        ChallengeResponses={"USERNAME": name, "NEW_PASSWORD": longest},
    )
    tokens = done.get("AuthenticationResult") or {}
    assert tokens.get("AccessToken"), f"the 256-character answer returned keys {sorted(done)!r}"
    assert cip.get_user(AccessToken=tokens["AccessToken"])["Username"] == name, (
        "the access token from the 256-character answer names a different user"
    )

    state = cip.admin_get_user(UserPoolId=pool, Username=name)["UserStatus"]
    assert state == "CONFIRMED", f"the completed challenge left the user {state!r}, expected CONFIRMED"
    later = sign_in(longest)
    assert later.get("AuthenticationResult", {}).get("AccessToken"), (
        f"signing in with the 256-character password returned keys {sorted(later)!r}"
    )
    stale = _client_error(lambda: sign_in(ISSUED))
    assert stale == REFUSED_LOGIN, f"the replaced issued password gave {stale!r}, expected {REFUSED_LOGIN!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
