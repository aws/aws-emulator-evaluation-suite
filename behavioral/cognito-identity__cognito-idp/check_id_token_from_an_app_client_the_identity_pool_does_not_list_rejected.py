"""id-token-from-an-app-client-the-identity-pool-does-not-list-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "id-token-from-an-app-client-the-identity-pool-does-not-list-rejected"
GROUP = "login-tokens"
SERVICES = ["cognito-identity", "cognito-idp"]

_PW = "Audience-Gate-913!"
_GUID_RE = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _check_shape(value, pattern, label):
    """An AssertionError unless ``value`` is a string that fully matches ``pattern``."""
    if not (isinstance(value, str) and re.fullmatch(pattern, value)):
        raise AssertionError(f"{label} does not match the documented shape {pattern!r}")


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


def _refused(fn):
    """``(code, message)`` from the ClientError ``fn`` raises; success is an AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused; it returned {out!r}")


def _app(idp, pool_id, name):
    return idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=name, GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]


def _token_for(idp, pool_id, client_id, user):
    res = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _PW},
    )
    return res["AuthenticationResult"]["IdToken"]


def _ids(cid, identity_pool):
    acc, more = set(), None
    while True:
        args = {"NextToken": more} if more else {}
        page = cid.list_identities(IdentityPoolId=identity_pool, MaxResults=60, **args)
        acc.update(i["IdentityId"] for i in page["Identities"])
        more = page.get("NextToken")
        if not more:
            return acc


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetId refuses an ID token whose audience is an app client the identity pool does not list
    (NotAuthorizedException); once that client is listed the same token finds the user's identity.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/getting-started-identity-pools-application.html
    """
    idp = ctx.client("cognito-idp")
    cid = ctx.client("cognito-identity")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-aud-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    _check_shape(pool_id, rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", "the user pool id")
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    listed_app = _app(idp, pool_id, "sim2real-listed")
    unlisted_app = _app(idp, pool_id, "sim2real-unlisted")
    _check_shape(listed_app, r"[\w+]{1,128}", "the listed app client id")
    _check_shape(unlisted_app, r"[\w+]{1,128}", "the unlisted app client id")
    assert listed_app != unlisted_app, "two app clients were given one client id"
    key = f"cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"

    name = ctx.unique_name("sim2real_xsvc_aud_").replace("-", "_")
    identity_pool = cid.create_identity_pool(
        IdentityPoolName=name,
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{"ProviderName": key, "ClientId": listed_app}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    id_shape = rf"{re.escape(ctx.region)}:{_GUID_RE}"
    _check_shape(identity_pool, id_shape, "the identity pool id")
    ctx.on_cleanup(_teardown(lambda: cid.delete_identity_pool(IdentityPoolId=identity_pool),
                             "ResourceNotFoundException"))

    user = ctx.unique_name("reader-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS", TemporaryPassword=_PW
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_PW, Permanent=True)
    from_listed = _token_for(idp, pool_id, listed_app, user)
    from_unlisted = _token_for(idp, pool_id, unlisted_app, user)

    got = _refused(lambda: cid.get_id(IdentityPoolId=identity_pool, Logins={key: from_unlisted}))
    assert got == (
        "NotAuthorizedException",
        "Token is not from a supported provider of this identity pool.",
    ), f"GetId with a token from an unlisted app client answered {got!r}"
    assert _ids(cid, identity_pool) == set(), "the refused GetId created an identity"

    identity_id = cid.get_id(IdentityPoolId=identity_pool, Logins={key: from_listed})["IdentityId"]
    _check_shape(identity_id, id_shape, "the IdentityId GetId returned")
    assert _ids(cid, identity_pool) == {identity_id}, (
        "the listed client's token did not leave exactly one identity in the pool"
    )

    cid.update_identity_pool(
        IdentityPoolId=identity_pool,
        IdentityPoolName=name,
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[
            {"ProviderName": key, "ClientId": listed_app},
            {"ProviderName": key, "ClientId": unlisted_app},
        ],
    )
    pool = cid.describe_identity_pool(IdentityPoolId=identity_pool)
    clients = sorted(p["ClientId"] for p in pool["CognitoIdentityProviders"])
    assert clients == sorted([listed_app, unlisted_app]), (
        f"the pool lists {len(clients)} app clients after the update, expected both"
    )

    now_found = cid.get_id(IdentityPoolId=identity_pool, Logins={key: from_unlisted})["IdentityId"]
    assert now_found == identity_id, (
        "once its client is listed, the second client's token resolved to a different identity "
        "than the same user's first token"
    )
    assert _ids(cid, identity_pool) == {identity_id}, "listing the client added a second identity"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
