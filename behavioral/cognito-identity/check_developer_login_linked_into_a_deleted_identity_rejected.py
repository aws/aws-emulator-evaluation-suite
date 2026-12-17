"""developer-login-linked-into-a-deleted-identity-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "developer-login-linked-into-a-deleted-identity-rejected"
GROUP = "developer-identities"
SERVICES = ["cognito-identity"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _assert_id(value: object, region: str, what: str) -> str:
    """``value`` is a ``<region>:<uuid>`` id as the model's IdentityId and IdentityPoolId patterns
    allow (at most 55 characters)."""
    assert isinstance(value, str) and len(value) <= 55 and re.fullmatch(
        rf"{re.escape(region)}:[0-9a-f-]{{36}}", value
    ), f"{what} is not a {region}:<uuid> id: {type(value).__name__} of length {len(str(value))}"
    return value


def _lookup(ci, pool_id: str, user: str) -> dict:
    """LookupDeveloperIdentity of ``user``; polls a bounded while a just-minted mapping propagates."""
    deadline = time.monotonic() + 60
    while True:
        try:
            return ci.lookup_developer_identity(
                IdentityPoolId=pool_id, DeveloperUserIdentifier=user, MaxResults=10
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotAuthorizedException":
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetOpenIdTokenForDeveloperIdentity naming an identity that DeleteIdentities removed is refused
    and links nothing, while naming a live guest identity links the login into it; without the
    IdentityId the same developer user mints a fresh identity.
    """
    ci = ctx.client("cognito-identity")
    provider = f"login.devlink.{uuid.uuid4().hex[:10]}"
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("devlink_").replace("-", "_"),
        AllowUnauthenticatedIdentities=True,
        DeveloperProviderName=provider,
        IdentityPoolTags={"check": CHECK},
    )["IdentityPoolId"]
    _assert_id(pool_id, ctx.region, "CreateIdentityPool IdentityPoolId")
    ctx.on_cleanup(_teardown(lambda p=pool_id: ci.delete_identity_pool(IdentityPoolId=p),
                             "ResourceNotFoundException"))

    # Positive control: a live guest identity takes the developer login and keeps its id.
    live_id = _assert_id(ci.get_id(IdentityPoolId=pool_id)["IdentityId"], ctx.region,
                         "the first GetId IdentityId")
    ctx.on_cleanup(lambda i=live_id: ci.delete_identities(IdentityIdsToDelete=[i]))
    user_live = f"user-{uuid.uuid4().hex[:12]}"
    linked = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, IdentityId=live_id, Logins={provider: user_live}
    )
    assert linked["IdentityId"] == live_id, "linking into the live guest identity moved the login"
    live_logins = ci.describe_identity(IdentityId=live_id).get("Logins", [])
    assert provider in live_logins, f"the live identity lists logins {live_logins!r}, not {provider!r}"

    gone_id = _assert_id(ci.get_id(IdentityPoolId=pool_id)["IdentityId"], ctx.region,
                         "the second GetId IdentityId")
    ctx.on_cleanup(lambda i=gone_id: ci.delete_identities(IdentityIdsToDelete=[i]))
    assert gone_id != live_id, "two GetId calls without logins returned one guest identity"
    deleted = ci.delete_identities(IdentityIdsToDelete=[gone_id])
    assert deleted["UnprocessedIdentityIds"] == [], (
        f"DeleteIdentities left {len(deleted['UnprocessedIdentityIds'])} identity unprocessed"
    )
    not_found = ("ResourceNotFoundException", f"Identity '{gone_id}' not found.")
    deadline = time.monotonic() + 60
    while True:
        try:
            ci.describe_identity(IdentityId=gone_id)
        except ClientError as exc:
            described = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        if time.monotonic() > deadline:
            raise AssertionError("DescribeIdentity still resolved the deleted identity after 60 s")
        time.sleep(2)
    assert described == not_found, f"expected {not_found!r}, got {described!r}"

    user_gone = f"user-{uuid.uuid4().hex[:12]}"
    got = _refusal(lambda: ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, IdentityId=gone_id, Logins={provider: user_gone}
    ))
    assert got == not_found, f"linking into the deleted identity: expected {not_found!r}, got {got!r}"

    # Nothing was linked: the developer user resolves to no identity.
    lookup = _refusal(lambda: ci.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier=user_gone, MaxResults=10
    ))
    unlinked = ("NotAuthorizedException", "You do not have access to this identity")
    assert lookup == unlinked, (
        f"lookup of the refused developer user: expected {unlinked!r}, got {lookup!r}"
    )

    # The same developer user without the dead IdentityId mints a fresh identity.
    fresh = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: user_gone}
    )
    fresh_id = _assert_id(fresh["IdentityId"], ctx.region, "the fresh IdentityId")
    ctx.on_cleanup(lambda i=fresh_id: ci.delete_identities(IdentityIdsToDelete=[i]))
    assert fresh_id not in (gone_id, live_id), "the developer user was given an existing identity"
    resolved = _lookup(ci, pool_id, user_gone)
    assert resolved["IdentityId"] == fresh_id, "the developer user resolves to another identity"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
