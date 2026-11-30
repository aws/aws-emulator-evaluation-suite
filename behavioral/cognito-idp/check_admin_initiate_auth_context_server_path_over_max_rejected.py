"""admin-initiate-auth-context-server-path-over-max-rejected."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-initiate-auth-context-server-path-over-max-rejected"
GROUP = "auth-context-validation"
SERVICES = ["cognito-idp"]

PATH_LIMIT = 131072
SIGN_IN_SECRET = "Hn4@wPz7!kTq2Ls9"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, but should have been refused: {got!r}")


def _gone_ok(undo, code: str):
    """A cleanup running ``undo``; only ``code`` means the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run_undo


def _context(path: str) -> dict:
    return {
        "IpAddress": "192.0.2.44",
        "ServerName": "app.example.com",
        "ServerPath": path,
        "HttpHeaders": [{"headerName": "User-Agent", "headerValue": "sample-client/1.0"}],
    }


def _subject(jwt: str) -> str:
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))["sub"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """AdminInitiateAuth signs a user in when ContextData.ServerPath is exactly 131072 characters
    and refuses 131073 with InvalidParameterException naming the bound, issuing no tokens."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-authctx-path-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="server-side-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    username = ctx.unique_name("sim2real-authctx-user-")
    created = idp.admin_create_user(UserPoolId=pool_id, Username=username,
                                    MessageAction="SUPPRESS")["User"]
    ctx.on_cleanup(_gone_ok(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                            "UserNotFoundException"))
    sub = next(a["Value"] for a in created["Attributes"] if a["Name"] == "sub")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=SIGN_IN_SECRET,
                                Permanent=True)

    def sign_in(path: str):
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": SIGN_IN_SECRET},
            ContextData=_context(path),
        )

    at_limit = "/" + "p" * (PATH_LIMIT - 1)
    over = at_limit + "p"
    assert (len(at_limit), len(over)) == (PATH_LIMIT, PATH_LIMIT + 1)

    got = _refusal(lambda: sign_in(over))
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{over}' at 'contextData.serverPath' failed to satisfy "
        f"constraint: Member must have length less than or equal to {PATH_LIMIT}",
    )
    assert got == want, (
        f"a {len(over)}-character ServerPath was refused with code {got[0]!r} and a "
        f"{len(got[1])}-character message starting {got[1][:120]!r}, expected {want[0]!r} and "
        f"the {len(want[1])}-character length error"
    )

    result = sign_in(at_limit)["AuthenticationResult"]
    assert _subject(result["IdToken"]) == sub, "the ID token's sub is not the signed-in user's"
    me = idp.get_user(AccessToken=result["AccessToken"])
    assert me["Username"] == username, (
        f"GetUser with the issued access token named {me['Username']!r}, expected the signed-in user"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
