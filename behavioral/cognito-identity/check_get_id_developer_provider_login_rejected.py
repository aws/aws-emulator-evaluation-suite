"""get-id-developer-provider-login-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-id-developer-provider-login-rejected"
GROUP = "developer-identities"
SERVICES = ["cognito-identity"]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _pool_identity_ids(ci, pool_id: str, must_hold: set[str]) -> set[str]:
    """Every identity id in the pool, read until each of ``must_hold`` is listed."""
    deadline = time.monotonic() + 60
    while True:
        ids: set[str] = set()
        token = None
        while True:
            page = ci.list_identities(
                IdentityPoolId=pool_id, MaxResults=60, **({"NextToken": token} if token else {})
            )
            ids.update(i["IdentityId"] for i in page.get("Identities", []))
            token = page.get("NextToken")
            if not token:
                break
        if must_hold <= ids or time.monotonic() > deadline:
            return ids
        time.sleep(2)


def _drop_pool(ci, pool_id: str) -> None:
    try:
        ci.delete_identity_pool(IdentityPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetId keyed by the pool's developer provider is refused as not a public provider and mints
    no identity, while the same developer user signs in through GetOpenIdTokenForDeveloperIdentity.
    """
    ci = ctx.client("cognito-identity")
    provider = ctx.unique_name("sim2real.devlogin.")
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real-getid-dev-"),
        AllowUnauthenticatedIdentities=True,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(lambda: _drop_pool(ci, pool_id))

    # Legal neighbour: GetId without logins mints a guest identity in this pool.
    guest = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
    before = _pool_identity_ids(ci, pool_id, {guest})
    assert before == {guest}, f"the new pool should hold only the guest identity, got {before!r}"

    user = ctx.unique_name("member-")
    got = _refusal(lambda: ci.get_id(IdentityPoolId=pool_id, Logins={provider: user}))
    assert got == ("InvalidParameterException", "Please provide a valid public provider"), (
        f"GetId with a developer-provider login answered {got!r}"
    )

    after = _pool_identity_ids(ci, pool_id, {guest})
    assert after == {guest}, f"the refused GetId must create no identity; the pool holds {after!r}"

    # The same login on the developer surface is accepted and becomes an authenticated identity.
    signed = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: user}
    )["IdentityId"]
    assert signed != guest, "the developer user must get its own identity, not the guest's"
    # The listing shows authenticated identities too, so the earlier guest-only read was an absence.
    listed = _pool_identity_ids(ci, pool_id, {guest, signed})
    assert listed == {guest, signed}, (
        f"the pool should list the guest and the developer identity, got {listed!r}"
    )
    found = ci.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier=user, MaxResults=10
    )
    assert found["IdentityId"] == signed, (
        f"the developer user should resolve to its new identity; lookup gave {found.get('IdentityId')!r}"
    )
    logins = ci.describe_identity(IdentityId=signed).get("Logins", [])
    assert logins == [provider], f"the developer identity should list only {provider!r}, got {logins!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
