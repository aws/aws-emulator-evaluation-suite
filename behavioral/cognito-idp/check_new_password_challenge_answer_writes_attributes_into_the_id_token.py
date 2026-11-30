"""new-password-challenge-answer-writes-attributes-into-the-id-token."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-password-challenge-answer-writes-attributes-into-the-id-token"
GROUP = "auth-challenges"
SERVICES = ["cognito-idp"]

_FIRST_SECRET = "Provisional-Key-41!"
_CHOSEN_SECRET = "Settled-Phrase-93?"
_INCORRECT = ("NotAuthorizedException", "Incorrect username or password.")


def _gone_ok(undo, *absent: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent:
                return
            raise

    return call


def _claims(jwt: str) -> dict:
    """The JSON payload segment of a compact JWT."""
    segment = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(outcome)!r}")


def _password_sign_in(idp, client_id: str, username: str, secret: str) -> dict:
    return idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": secret},
    )


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Answering NEW_PASSWORD_REQUIRED with a userAttributes.* entry stores that attribute, the issued
    ID token carries it as a claim, and the chosen password then signs in while the first one fails.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_RespondToAuthChallenge.html
    """
    idp = ctx.client("cognito-idp")
    pool_name = ctx.unique_name("sim2real-npr-attr-")
    pool_id = idp.create_user_pool(
        PoolName=pool_name,
        UserPoolTags={"sim2real": CHECK},
        Policies={"PasswordPolicy": {"MinimumLength": 8, "RequireUppercase": False,
                                     "RequireLowercase": False, "RequireNumbers": False,
                                     "RequireSymbols": False}},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-npr-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    username = ctx.unique_name("member-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, TemporaryPassword=_FIRST_SECRET, MessageAction="SUPPRESS"
    )
    ctx.on_cleanup(_gone_ok(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))

    started = _password_sign_in(idp, client_id, username, _FIRST_SECRET)
    assert started.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"a FORCE_CHANGE_PASSWORD sign-in returned challenge {started.get('ChallengeName')!r}"
    )
    offered = json.loads(started["ChallengeParameters"]["userAttributes"])
    assert "given_name" not in offered, f"given_name was offered before it was set: {sorted(offered)!r}"

    given_name = "Martha"
    finished = idp.respond_to_auth_challenge(
        ClientId=client_id,
        ChallengeName="NEW_PASSWORD_REQUIRED",
        Session=started["Session"],
        ChallengeResponses={
            "USERNAME": username,
            "NEW_PASSWORD": _CHOSEN_SECRET,
            "userAttributes.given_name": given_name,
        },
    )
    assert "ChallengeName" not in finished, f"the answer led to another challenge {finished.get('ChallengeName')!r}"
    tokens = finished["AuthenticationResult"]
    id_claims = _claims(tokens["IdToken"])
    assert id_claims.get("given_name") == given_name, (
        f"ID token given_name is {id_claims.get('given_name')!r}, expected {given_name!r}"
    )
    assert id_claims.get("cognito:username") == username, (
        f"ID token cognito:username is {id_claims.get('cognito:username')!r}, expected {username!r}"
    )
    assert id_claims.get("aud") == client_id, "the ID token audience is not the app client that signed in"
    assert id_claims.get("token_use") == "id", f"token_use is {id_claims.get('token_use')!r}"

    stored = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    attrs = {a["Name"]: a["Value"] for a in stored["UserAttributes"]}
    assert stored["UserStatus"] == "CONFIRMED", f"user status after the answer is {stored['UserStatus']!r}"
    assert attrs.get("given_name") == given_name, f"stored given_name is {attrs.get('given_name')!r}"

    profile = idp.get_user(AccessToken=tokens["AccessToken"])
    self_attrs = {a["Name"]: a["Value"] for a in profile["UserAttributes"]}
    assert self_attrs.get("given_name") == given_name, f"GetUser given_name is {self_attrs.get('given_name')!r}"

    again = _password_sign_in(idp, client_id, username, _CHOSEN_SECRET)
    assert "ChallengeName" not in again, f"the chosen password met challenge {again.get('ChallengeName')!r}"
    assert _claims(again["AuthenticationResult"]["IdToken"]).get("given_name") == given_name, (
        "a later sign-in's ID token lost the given_name set during the challenge"
    )

    got = _refusal(lambda: _password_sign_in(idp, client_id, username, _FIRST_SECRET))
    assert got == _INCORRECT, f"the replaced temporary password gave {got!r}, expected {_INCORRECT!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
