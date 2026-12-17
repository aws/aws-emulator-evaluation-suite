"""get-open-id-token-links-an-unseen-login-to-the-identity-passed-in."""
from __future__ import annotations

import base64
import json
import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-open-id-token-links-an-unseen-login-to-the-identity-passed-in"
GROUP = "linking"
SERVICES = ["cognito-identity"]

_IDENTITY_ID = r"[\w-]+:[0-9a-f-]+"


def _refused(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an answer instead fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _undo(delete, *gone_codes: str):
    """Teardown that runs ``delete`` and tolerates only the resource's own not-found codes."""

    def _go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _jwt_body(token: str) -> dict:
    """The decoded claim set of a compact JWT."""
    segment = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def _user_pool_provider(ctx, idp, tag: str) -> tuple[str, str, str]:
    """A tagged user pool and admin-auth app client; returns (pool id, client id, Logins key)."""
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-lnk-{tag}-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _undo(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"user pool id {pool_id!r} is not '<region>_<suffix>'"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=f"linker-{tag}",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), f"app client id {client_id!r} is malformed"
    return pool_id, client_id, f"cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"


def _id_token(idp, pool_id: str, client_id: str, username: str) -> str:
    """Create a confirmed member of the pool and sign it in; returns its ID token."""
    password = f"Lk7!{uuid.uuid4().hex[:16]}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )
    signed_in = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    return signed_in["AuthenticationResult"]["IdToken"]


def _pool_identities(ci, pool_id: str) -> set[str]:
    """Every identity id the identity pool holds, across pages."""
    ids, token = set(), None
    while True:
        kwargs = {"IdentityPoolId": pool_id, "MaxResults": 60}
        if token:
            kwargs["NextToken"] = token
        page = ci.list_identities(**kwargs)
        ids.update(i["IdentityId"] for i in page.get("Identities", []))
        token = page.get("NextToken")
        if not token:
            return ids


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetOpenIdToken given a login no identity holds links it to the identity passed in and returns
    that same IdentityId, minting none; a second user of a provider the identity holds is refused.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")

    up_first, app_first, key_first = _user_pool_provider(ctx, idp, "one")
    up_second, app_second, key_second = _user_pool_provider(ctx, idp, "two")
    token_first = _id_token(idp, up_first, app_first, "first-provider-member")
    token_second = _id_token(idp, up_second, app_second, "second-provider-member")
    token_extra = _id_token(idp, up_second, app_second, "second-provider-other")

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_lnk_"),
        AllowUnauthenticatedIdentities=False,
        AllowClassicFlow=True,
        CognitoIdentityProviders=[
            {"ProviderName": key_first, "ClientId": app_first},
            {"ProviderName": key_second, "ClientId": app_second},
        ],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _undo(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(_IDENTITY_ID, pool_id), f"identity pool id {pool_id!r} is not id-shaped"

    identity_id = ci.get_id(IdentityPoolId=pool_id, Logins={key_first: token_first})["IdentityId"]
    assert re.fullmatch(_IDENTITY_ID, identity_id) and identity_id.startswith(f"{ctx.region}:"), (
        f"GetId returned {identity_id!r}, expected '{ctx.region}:<guid>'"
    )
    before = ci.describe_identity(IdentityId=identity_id).get("Logins", [])
    assert before == [key_first], f"before linking the identity holds {len(before)} provider(s)"

    linked = ci.get_open_id_token(
        IdentityId=identity_id, Logins={key_first: token_first, key_second: token_second}
    )
    assert linked["IdentityId"] == identity_id, (
        f"linking an unseen login returned another identity ({linked['IdentityId']!r})"
    )
    subject = _jwt_body(linked["Token"]).get("sub")
    assert subject == identity_id, f"the linked token's sub is {subject!r}, not the identity"

    after = sorted(ci.describe_identity(IdentityId=identity_id).get("Logins", []))
    assert after == sorted([key_first, key_second]), (
        f"after linking the identity holds {len(after)} provider(s), expected both"
    )
    via_second = ci.get_id(IdentityPoolId=pool_id, Logins={key_second: token_second})["IdentityId"]
    assert via_second == identity_id, "the newly linked login resolves to a different identity"
    population = _pool_identities(ci, pool_id)
    assert population == {identity_id}, (
        f"linking must not mint an identity; the pool holds {len(population)} identities"
    )

    got = _refused(
        lambda: ci.get_open_id_token(
            IdentityId=identity_id, Logins={key_first: token_first, key_second: token_extra}
        )
    )
    assert got == ("ResourceConflictException", "Cannot link these logins."), (
        f"linking a second user of a provider the identity holds answered {got!r}"
    )
    kept = sorted(ci.describe_identity(IdentityId=identity_id).get("Logins", []))
    assert kept == sorted([key_first, key_second]), (
        f"the refused link changed the identity's providers to {len(kept)} entries"
    )
    still = ci.get_id(IdentityPoolId=pool_id, Logins={key_second: token_second})["IdentityId"]
    assert still == identity_id, "after the refused link the linked login moved to another identity"
    assert _pool_identities(ci, pool_id) == {identity_id}, "the refused link minted an identity"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
