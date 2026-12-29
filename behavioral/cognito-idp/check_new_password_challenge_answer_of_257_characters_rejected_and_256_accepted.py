"""new-password-challenge-answer-of-257-characters-rejected-and-256-accepted."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-password-challenge-answer-of-257-characters-rejected-and-256-accepted"
GROUP = "limits"
SERVICES = ["cognito-idp"]

LIMIT = 256
FLOWS = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
TEMPORARY = "Issued-Temp-4$"
WRONG = ("NotAuthorizedException", "Incorrect username or password.")
TOO_LONG = ("InvalidParameterException", "Invalid attributes given, new password is too long")


def _secret(length: int) -> str:
    """A password of ``length`` characters with upper, lower, digit and symbol characters."""
    return "Hx5+" + "".join("gB7=vL3~"[i % 8] for i in range(length - 4))


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(answer)!r}")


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
    """A NEW_PASSWORD_REQUIRED answer of 257 characters is refused and leaves the user
    FORCE_CHANGE_PASSWORD; 256 characters on the same session complete sign-in and become the password.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-npr-len-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"CreateUserPool returned an Id of {len(pool_id)} chars, not <region>_<alphanumerics>"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-npr-app-"), ExplicitAuthFlows=FLOWS,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda p=pool_id, c=client_id: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"CreateUserPoolClient returned a ClientId of {len(client_id)} chars off [\\w+]+"
    )

    user = ctx.unique_name("sim2real-u-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, TemporaryPassword=TEMPORARY,
                          MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(lambda p=pool_id, u=user: idp.admin_delete_user(UserPoolId=p, Username=u),
                             "UserNotFoundException", "ResourceNotFoundException"))

    started = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": TEMPORARY},
    )
    assert started.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"the temporary password opened challenge {started.get('ChallengeName')!r}"
    )
    session = started.get("Session")
    assert isinstance(session, str) and 20 <= len(session) <= 4096, (
        f"the NEW_PASSWORD_REQUIRED challenge carried a Session of type {type(session).__name__}"
    )

    def answer(password):
        return lambda: idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED", Session=session,
            ChallengeResponses={"USERNAME": user, "NEW_PASSWORD": password},
        )

    at_limit = _secret(LIMIT)
    over_limit = _secret(LIMIT + 1)
    assert (len(at_limit), len(over_limit)) == (LIMIT, LIMIT + 1), "password lengths were built wrong"

    got = _refusal(answer(over_limit))
    assert got == TOO_LONG, f"a 257-character NEW_PASSWORD gave {got!r}, expected {TOO_LONG!r}"
    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "FORCE_CHANGE_PASSWORD", f"the refused answer left the user {status!r}"

    done = answer(at_limit)()
    result = done.get("AuthenticationResult")
    assert result and result.get("AccessToken"), f"the 256-character answer returned keys {sorted(done)!r}"
    me = idp.get_user(AccessToken=result["AccessToken"])
    assert me["Username"] == user, "the 256-character answer signed in as a different user"

    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "CONFIRMED", f"after the 256-character answer the user is {status!r}, expected CONFIRMED"

    again = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": at_limit},
    )
    assert "AuthenticationResult" in again, f"the new 256-character password returned keys {sorted(again)!r}"
    old = _refusal(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": TEMPORARY},
    ))
    assert old == WRONG, f"the replaced temporary password gave {old!r}, expected {WRONG!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
