"""developer-login-keyed-by-the-token-issuer-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "developer-login-keyed-by-the-token-issuer-rejected"
GROUP = "developer-identity"
SERVICES = ["cognito-identity"]

# The Logins key the enhanced flow uses for developer tokens of this Region's pools.
_ISSUER_KEY = "cognito-identity.amazonaws.com"


def _refusal(fn) -> tuple[str, str]:
    """The (Code, Message) ``fn`` is refused with; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_pool(ci, pool_id: str):
    def undo() -> None:
        try:
            ci.delete_identity_pool(IdentityPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _identities(ci, pool_id: str) -> set[str]:
    """Every identity id the pool lists, across pages."""
    ids: set[str] = set()
    token = None
    while True:
        kw = {"NextToken": token} if token else {}
        page = ci.list_identities(IdentityPoolId=pool_id, MaxResults=60, **kw)
        ids |= {i["IdentityId"] for i in page.get("Identities", [])}
        token = page.get("NextToken")
        if not token:
            return ids


def _listed(ci, pool_id: str, identity_id: str) -> set[str]:
    """Poll the pool's listing until it shows ``identity_id``; raise if it never does."""
    for _ in range(10):
        ids = _identities(ci, pool_id)
        if identity_id in ids:
            return ids
        time.sleep(1)
    raise AssertionError("the issued identity never appeared in the pool's listing")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetOpenIdTokenForDeveloperIdentity refuses a Logins map keyed by the token issuer, even with a
    valid token of the pool, and mints no identity; the pool's own developer key is still served.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/developer-authenticated-identities.html
    """
    ci = ctx.client("cognito-identity")
    provider = "login.issuerkey.example"
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_issuerkey_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_drop_pool(ci, pool_id))

    user = ctx.unique_name("holder-")
    issued = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: user}
    )
    identity_id = issued["IdentityId"]
    token = issued["Token"]
    assert isinstance(token, str) and token.count(".") == 2, "the issued token is not a compact JWT"

    before = _listed(ci, pool_id, identity_id)
    assert before == {identity_id}, (
        f"the pool lists {len(before)} identities, expected only the one issued"
    )

    got = _refusal(
        lambda: ci.get_open_id_token_for_developer_identity(
            IdentityPoolId=pool_id, Logins={_ISSUER_KEY: token}
        )
    )
    assert got == (
        "InvalidParameterException",
        "This identity pool does not support the specified developer provider.",
    ), f"a Logins map keyed by the token issuer was answered {got!r}"

    after = _identities(ci, pool_id)
    assert after == {identity_id}, (
        f"after the refusal the pool lists {len(after)} identities, expected only the one issued"
    )

    again = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: user}
    )
    assert again["IdentityId"] == identity_id, (
        "the pool's own developer key resolved the user to a different identity"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
