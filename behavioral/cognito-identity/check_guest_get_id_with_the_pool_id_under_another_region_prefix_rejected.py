"""guest-get-id-with-the-pool-id-under-another-region-prefix-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guest-get-id-with-the-pool-id-under-another-region-prefix-rejected"
GROUP = "guest-access"
SERVICES = ["cognito-identity"]


def _refused(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: keys {sorted(answer)!r}")


def _guests(ci, pool_id):
    """Every identity of the pool, across pages, as ``{IdentityId: Logins}``."""
    found, token = {}, None
    while True:
        kw = {"IdentityPoolId": pool_id, "MaxResults": 60}
        if token:
            kw["NextToken"] = token
        page = ci.list_identities(**kw)
        found.update({i["IdentityId"]: i.get("Logins", []) for i in page.get("Identities", [])})
        token = page.get("NextToken")
        if not token:
            return found


def _listing_with(ci, pool_id, wanted):
    """The pool's identities once the listing shows every id in ``wanted``, polled for 30 s."""
    deadline = time.monotonic() + 30
    while True:
        held = _guests(ci, pool_id)
        if set(wanted) <= set(held) or time.monotonic() > deadline:
            return held
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """Guest GetId creates an identity only for the pool id this Region issued: the same id under
    another Region's prefix is refused as not found and creates nothing in the pool.

    Reference: https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_GetId.html
    """
    ci = ctx.client("cognito-identity")
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_guestregion_"),
        AllowUnauthenticatedIdentities=True,
        IdentityPoolTags={"sim2real": GROUP},
    )["IdentityPoolId"]
    ctx.on_cleanup(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id))
    prefix, guid = pool_id.split(":", 1)
    assert prefix == ctx.region, f"the pool id's prefix is {prefix!r}, not the Region {ctx.region!r}"

    first = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
    assert first.startswith(f"{ctx.region}:"), "the guest identity id does not carry the Region prefix"

    # Only the prefix of the pool's own id changes: no pool or other resource exists in that Region.
    elsewhere = "eu-west-1" if ctx.region != "eu-west-1" else "us-east-1"
    foreign_id = f"{elsewhere}:{guid}"
    got = _refused(lambda: ci.get_id(IdentityPoolId=foreign_id))
    assert got == ("ResourceNotFoundException", f"IdentityPool '{foreign_id}' not found."), (
        f"guest GetId with the pool id under another Region's prefix answered {got!r}"
    )

    held = _listing_with(ci, pool_id, [first])
    assert list(held) == [first] and held[first] == [], (
        f"after the refusal the pool holds {len(held)} identities, expected only the first guest "
        f"(first present={first in held})"
    )

    second = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
    assert second != first, "a second guest GetId returned the first guest's identity"
    described = ci.describe_identity(IdentityId=second)
    assert described["IdentityId"] == second and not described.get("Logins"), (
        f"the second guest identity reads back with {len(described.get('Logins') or [])} logins"
    )
    assert set(_listing_with(ci, pool_id, [first, second])) == {first, second}, (
        "the pool does not hold exactly the two guest identities its own id created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
