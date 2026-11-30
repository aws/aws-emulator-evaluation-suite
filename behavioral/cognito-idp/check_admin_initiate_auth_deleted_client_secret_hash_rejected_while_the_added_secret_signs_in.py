"""admin-initiate-auth-deleted-client-secret-hash-rejected-while-the-added-secret-signs-in."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-initiate-auth-deleted-client-secret-hash-rejected-while-the-added-secret-signs-in"
GROUP = "client-secret-rotation"
SERVICES = ["cognito-idp"]

_PASSWORD = "Rotation-Check-9f2!"
# A deleted secret is retired by the service, not at the instant DeleteUserPoolClientSecret returns.
_RETIRE_BUDGET_S = 120.0


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """While an app client holds two secrets, a SECRET_HASH from either signs a user in; once the
    original secret is deleted its hash is refused with NotAuthorizedException, the added secret's
    hash still signs in, and DescribeUserPoolClient stops returning a ClientSecret.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-client-apps.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-secretrot-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    username = ctx.unique_name("sim2real-rotuser-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)

    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="rotating-backend", GenerateSecret=True,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]
    client_id, original = app["ClientId"], app["ClientSecret"]
    original_ids = _secret_ids(idp, pool_id, client_id)
    assert len(original_ids) == 1, f"a new secret client lists {len(original_ids)} secrets, expected 1"
    (original_id,) = original_ids

    def sign_in(secret: str) -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD,
                            "SECRET_HASH": _secret_hash(username, client_id, secret)},
        )

    _assert_signed_in(sign_in(original), username, client_id, "the original secret, alone")

    added = idp.add_user_pool_client_secret(UserPoolId=pool_id, ClientId=client_id)
    added_id = added["ClientSecretDescriptor"]["ClientSecretId"]
    added_secret = added["ClientSecretDescriptor"]["ClientSecretValue"]
    assert added_secret != original, "AddUserPoolClientSecret returned the original secret's value"
    _assert_signed_in(sign_in(original), username, client_id, "the original secret, beside a second")
    _assert_signed_in(sign_in(added_secret), username, client_id, "the added secret")

    idp.delete_user_pool_client_secret(UserPoolId=pool_id, ClientId=client_id,
                                       ClientSecretId=original_id)
    listed = _secret_ids(idp, pool_id, client_id)
    assert listed == {added_id}, (
        f"after deleting the original secret the client lists {len(listed)} secrets; the added "
        f"one is present: {added_id in listed}, the deleted one: {original_id in listed}"
    )

    refused = _until_refused(lambda: sign_in(original))
    assert refused == ("NotAuthorizedException", f"Unable to verify secret hash for client {client_id}"), (
        f"a SECRET_HASH from the deleted secret was answered {refused!r}"
    )

    # The refusal changed nothing: the added secret still signs in and the client keeps it.
    _assert_signed_in(sign_in(added_secret), username, client_id, "the added secret, after the delete")
    described = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]
    assert "ClientSecret" not in described, (
        "DescribeUserPoolClient still returns a ClientSecret after the generated secret was deleted; "
        f"it equals the deleted one: {described.get('ClientSecret') == original}, "
        f"the added one: {described.get('ClientSecret') == added_secret}"
    )
    assert _secret_ids(idp, pool_id, client_id) == {added_id}, "the secret list changed after sign-in"


def _secret_hash(username: str, client_id: str, secret: str) -> str:
    digest = hmac.new(secret.encode(), (username + client_id).encode(), hashlib.sha256).digest()
    return base64.b64encode(digest).decode()


def _secret_ids(idp, pool_id: str, client_id: str) -> set[str]:
    ids, token = set(), None
    while True:
        kwargs = {"UserPoolId": pool_id, "ClientId": client_id}
        if token:
            kwargs["NextToken"] = token
        page = idp.list_user_pool_client_secrets(**kwargs)
        ids |= {s["ClientSecretId"] for s in page.get("ClientSecrets", [])}
        token = page.get("NextToken")
        if not token:
            return ids


def _assert_signed_in(result: dict, username: str, client_id: str, what: str) -> None:
    auth = result.get("AuthenticationResult")
    assert auth and isinstance(auth.get("AccessToken"), str), (
        f"a SECRET_HASH from {what} did not issue tokens; response members {sorted(result)!r}"
    )
    claims = _claims(auth["AccessToken"])
    assert (claims.get("client_id"), claims.get("username"), claims.get("token_use")) == (
        client_id, username, "access"), (
        f"the token issued for {what} names the client: {claims.get('client_id') == client_id}, "
        f"the user: {claims.get('username') == username}, token_use {claims.get('token_use')!r}"
    )


def _claims(jwt: str) -> dict:
    payload = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _until_refused(call) -> tuple[str, str]:
    """``(code, message)`` of the first refusal of ``call``; raises if it keeps succeeding."""
    deadline, pause = time.monotonic() + _RETIRE_BUDGET_S, 1.0
    while True:
        try:
            call()
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message", "")
        if time.monotonic() + pause > deadline:
            raise AssertionError(
                f"a SECRET_HASH from the deleted secret still signed in after {_RETIRE_BUDGET_S:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
