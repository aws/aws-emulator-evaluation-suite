"""supplied-client-secret-with-hyphens-signs-admin-sign-in."""
from __future__ import annotations

import base64
import hashlib
import hmac

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "supplied-client-secret-with-hyphens-signs-admin-sign-in"
GROUP = "client-secrets"
SERVICES = ["cognito-idp"]

_SUPPLIED_SECRET = "Kq7v-Rm2x-Tz9p-Lw4n-Bc8d-Hf3j"
_UNKNOWN_SECRET = "Kq7v_Rm2x_Tz9p_Lw4n_Bc8d_Hf3j"
_PASSWORD = "Wv8#qLr2!mZt5xPa"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _guarded(undo, *gone: str):
    """Cleanup that treats only the named not-found codes as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _secret_hash(secret: str, username: str, client_id: str) -> str:
    digest = hmac.new(secret.encode(), (username + client_id).encode(), hashlib.sha256).digest()
    return base64.b64encode(digest).decode()


def _secret_ids(idp, pool_id: str, client_id: str) -> list[str]:
    ids, token = [], None
    while True:
        kwargs = {"UserPoolId": pool_id, "ClientId": client_id}
        if token:
            kwargs["NextToken"] = token
        page = idp.list_user_pool_client_secrets(**kwargs)
        ids += [d["ClientSecretId"] for d in page["ClientSecrets"]]
        token = page.get("NextToken")
        if not token:
            return ids


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A caller-supplied client secret containing '-' is stored without its value echoed, and
    a SECRET_HASH keyed with it signs a password sign-in that a hash from an unknown secret cannot.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-hyphsecret-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-hyphsecret-app-"),
        GenerateSecret=True,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _guarded(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    username = ctx.unique_name("member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _guarded(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )

    def _sign_in(secret: str):
        return idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={
                "USERNAME": username,
                "PASSWORD": _PASSWORD,
                "SECRET_HASH": _secret_hash(secret, username, client_id),
            },
        )

    before = _secret_ids(idp, pool_id, client_id)
    assert len(before) == 1, f"a generated-secret client listed {len(before)} secrets, expected 1"

    added = idp.add_user_pool_client_secret(
        UserPoolId=pool_id, ClientId=client_id, ClientSecret=_SUPPLIED_SECRET
    )["ClientSecretDescriptor"]
    assert "ClientSecretValue" not in added, (
        f"a supplied secret's descriptor carried keys {sorted(added)!r}; its value is not returned"
    )
    after = _secret_ids(idp, pool_id, client_id)
    assert sorted(after) == sorted(before + [added["ClientSecretId"]]), (
        f"listed {len(after)} secrets after adding one to {len(before)}"
    )

    code, message = _refusal(lambda: _sign_in(_UNKNOWN_SECRET))
    assert (code, message) == (
        "NotAuthorizedException",
        f"Unable to verify secret hash for client {client_id}",
    ), f"signing with a secret the client never held gave {code!r}: {message!r}"

    tokens = _sign_in(_SUPPLIED_SECRET)["AuthenticationResult"]
    assert tokens.get("AccessToken") and tokens.get("TokenType") == "Bearer", (
        f"sign-in signed with the supplied secret returned keys {sorted(tokens)!r}"
    )
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == username, "the access token resolved to a different user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
