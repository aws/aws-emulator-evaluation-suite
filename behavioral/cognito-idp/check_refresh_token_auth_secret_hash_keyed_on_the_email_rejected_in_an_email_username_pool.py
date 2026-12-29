"""refresh-token-auth-secret-hash-keyed-on-the-email-rejected-in-an-email-username-pool."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-token-auth-secret-hash-keyed-on-the-email-rejected-in-an-email-username-pool"
GROUP = "refresh-token"
SERVICES = ["cognito-idp"]

SIGN_IN_PASSWORD = "Kx7#tidal-Harbor-42"
MAILBOX = "success@simulator.amazonses.com"


def _keep_going(undo, *gone_codes: str):
    """Cleanup callable whose failure raises, except for the codes meaning already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _hash_for(name: str, app_id: str, app_secret: str) -> str:
    """The client-secret hash: base64 of HMAC-SHA256 over name + client id, keyed by the secret."""
    mac = hmac.new(app_secret.encode(), f"{name}{app_id}".encode(), hashlib.sha256)
    return base64.b64encode(mac.digest()).decode()


def _claims(jwt: str) -> dict:
    """The decoded payload segment of a JWT."""
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a pool signing in by email, a secret client signs in with a SECRET_HASH over the email, but
    REFRESH_TOKEN_AUTH refuses that hash (NotAuthorizedException) and accepts one over the sub claim.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/signing-up-users-in-your-app.html
    """
    idp = ctx.client("cognito-idp")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-emlrf-"),
        UsernameAttributes=["email"],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_keep_going(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                               "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool), (
        f"the user pool id (length {len(pool)}) is not the Region, an underscore and an alphanumeric suffix"
    )

    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name("sim2real-behav-emlrf-app-"),
        GenerateSecret=True,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]
    app_id = app["ClientId"]
    ctx.on_cleanup(_keep_going(
        lambda p=pool, a=app_id: idp.delete_user_pool_client(UserPoolId=p, ClientId=a),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[\w+]+", app_id), f"the app client id (length {len(app_id)}) is not word characters"
    app_secret = app.get("ClientSecret")
    assert isinstance(app_secret, str) and re.fullmatch(r"[\w+]+", app_secret), (
        "a client created with GenerateSecret returned no client secret of word characters"
    )

    made = idp.admin_create_user(
        UserPoolId=pool,
        Username=MAILBOX,
        UserAttributes=[{"Name": "email", "Value": MAILBOX},
                        {"Name": "email_verified", "Value": "true"}],
        MessageAction="SUPPRESS",
    )["User"]
    ctx.on_cleanup(_keep_going(
        lambda p=pool: idp.admin_delete_user(UserPoolId=p, Username=MAILBOX),
        "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool, Username=MAILBOX,
                                Password=SIGN_IN_PASSWORD, Permanent=True)

    signed_in = idp.admin_initiate_auth(
        UserPoolId=pool,
        ClientId=app_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": MAILBOX, "PASSWORD": SIGN_IN_PASSWORD,
                        "SECRET_HASH": _hash_for(MAILBOX, app_id, app_secret)},
    )
    tokens = signed_in.get("AuthenticationResult") or {}
    assert isinstance(tokens.get("RefreshToken"), str) and tokens["RefreshToken"], (
        f"sign-in by email with an email-keyed SECRET_HASH returned no refresh token: "
        f"keys {sorted(signed_in)!r}"
    )
    sub = _claims(tokens["IdToken"])["sub"]
    assert sub == made["Username"], (
        f"the ID token's sub claim does not name the user's internal username "
        f"(claim of length {len(sub)}, username of length {len(made['Username'])})"
    )
    assert sub != MAILBOX, "the internal username of an email-username pool equals the email"

    refused = _refusal(lambda: idp.initiate_auth(
        ClientId=app_id,
        AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": tokens["RefreshToken"],
                        "SECRET_HASH": _hash_for(MAILBOX, app_id, app_secret)},
    ))
    want = ("NotAuthorizedException", f"Unable to verify secret hash for client {app_id}")
    assert refused == want, f"refresh with an email-keyed SECRET_HASH gave {refused!r}, expected {want!r}"

    renewed = idp.initiate_auth(
        ClientId=app_id,
        AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": tokens["RefreshToken"],
                        "SECRET_HASH": _hash_for(sub, app_id, app_secret)},
    ).get("AuthenticationResult") or {}
    assert renewed.get("AccessToken") and renewed.get("IdToken"), (
        f"refresh with a sub-keyed SECRET_HASH returned keys {sorted(renewed)!r}, "
        f"expected AccessToken and IdToken"
    )
    assert renewed["AccessToken"] != tokens["AccessToken"], (
        "the refresh returned the sign-in access token instead of a new one"
    )

    me = idp.get_user(AccessToken=renewed["AccessToken"])
    attrs = {a["Name"]: a["Value"] for a in me["UserAttributes"]}
    assert me["Username"] == sub, "GetUser with the refreshed access token names another user"
    assert attrs.get("email") == MAILBOX, (
        f"GetUser with the refreshed access token shows email {attrs.get('email')!r}, expected {MAILBOX!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
