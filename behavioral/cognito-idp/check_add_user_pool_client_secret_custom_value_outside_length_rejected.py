"""add-user-pool-client-secret-custom-value-outside-length-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-user-pool-client-secret-custom-value-outside-length-rejected"
GROUP = "client-secret-validation"
SERVICES = ["cognito-idp"]

_MIN, _MAX = 24, 64
_PASSWORD = "Copper-Meadow-31"


def _guarded(undo, *gone: str):
    """Run ``undo``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"call was accepted but should have been refused: {out!r}")


def _secret_value(n: int, salt: str) -> str:
    """An ``n``-character secret of word characters, distinct per ``salt``."""
    return (hashlib.sha256(salt.encode()).hexdigest() * 2)[:n]


def _secret_hash(secret: str, username: str, client_id: str) -> str:
    digest = hmac.new(secret.encode(), (username + client_id).encode(), hashlib.sha256).digest()
    return base64.b64encode(digest).decode()


def _sign_in(idp, pool_id, client_id, username, secret_hash) -> dict:
    return idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD, "SECRET_HASH": secret_hash},
    )


def _secret_ids(idp, pool_id: str, client_id: str) -> set:
    ids, token = set(), None
    while True:
        kw = {"NextToken": token} if token else {}
        page = idp.list_user_pool_client_secrets(UserPoolId=pool_id, ClientId=client_id, **kw)
        ids |= {s["ClientSecretId"] for s in page["ClientSecrets"]}
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A caller-supplied client secret of 23 or 65 characters is refused and adds nothing, while
    24- and 64-character secrets are stored and each one signs a SECRET_HASH that authenticates.
    """
    idp = ctx.client("cognito-idp")
    # Client-side length checks are off so the out-of-range secrets reach the service.
    raw = ctx.client("cognito-idp", config=Config(parameter_validation=False))
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-secretlen-"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-secretlen-app-"),
        GenerateSecret=True,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]
    client_id = client["ClientId"]
    ctx.on_cleanup(
        _guarded(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )
    generated_ids = _secret_ids(idp, pool_id, client_id)
    assert len(generated_ids) == 1, f"a new secret client lists {len(generated_ids)} secrets, expected 1"

    username = ctx.unique_name("member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _guarded(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True)

    for n, message in (
        (_MIN - 1, f"Client secret must be at least {_MIN} characters long."),
        (
            _MAX + 1,
            "1 validation error detected: Value at 'clientSecret' failed to satisfy constraint: "
            f"Member must have length less than or equal to {_MAX}",
        ),
    ):
        value = _secret_value(n, f"{client_id}-{n}")
        got = _refusal(
            lambda v=value: raw.add_user_pool_client_secret(UserPoolId=pool_id, ClientId=client_id, ClientSecret=v)
        )
        want = ("InvalidParameterException", message)
        assert got == want, f"{n}-character client secret: expected {want!r}, got {got!r}"
        got = _refusal(lambda v=value: _sign_in(idp, pool_id, client_id, username, _secret_hash(v, username, client_id)))
        unverified = ("NotAuthorizedException", f"Unable to verify secret hash for client {client_id}")
        assert got == unverified, f"a hash from the refused {n}-character secret answered {got!r}"

    listed = _secret_ids(idp, pool_id, client_id)
    assert listed == generated_ids, f"refused secrets changed the list: {len(listed)} secrets, expected 1"

    short = _secret_value(_MIN, f"{client_id}-min")
    added = idp.add_user_pool_client_secret(UserPoolId=pool_id, ClientId=client_id, ClientSecret=short)
    descriptor = added["ClientSecretDescriptor"]
    assert "ClientSecretValue" not in descriptor, "a caller-supplied secret was echoed back in the response"
    result = _sign_in(idp, pool_id, client_id, username, _secret_hash(short, username, client_id))
    assert "AccessToken" in result.get("AuthenticationResult", {}), (
        f"a SECRET_HASH from the {_MIN}-character secret did not authenticate: {sorted(result)!r}"
    )

    for sid in generated_ids:
        idp.delete_user_pool_client_secret(UserPoolId=pool_id, ClientId=client_id, ClientSecretId=sid)
    long = _secret_value(_MAX, f"{client_id}-max")
    idp.add_user_pool_client_secret(UserPoolId=pool_id, ClientId=client_id, ClientSecret=long)
    result = _sign_in(idp, pool_id, client_id, username, _secret_hash(long, username, client_id))
    assert "AccessToken" in result.get("AuthenticationResult", {}), (
        f"a SECRET_HASH from the {_MAX}-character secret did not authenticate: {sorted(result)!r}"
    )
    final = _secret_ids(idp, pool_id, client_id)
    assert descriptor["ClientSecretId"] in final and len(final) == 2 and not final & generated_ids, (
        f"after swapping the generated secret out, {len(final)} secrets listed; expected the "
        f"{_MIN}- and {_MAX}-character ones only"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
