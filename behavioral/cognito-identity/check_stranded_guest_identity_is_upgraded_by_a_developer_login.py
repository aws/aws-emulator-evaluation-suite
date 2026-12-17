"""stranded-guest-identity-is-upgraded-by-a-developer-login."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stranded-guest-identity-is-upgraded-by-a-developer-login"
GROUP = "unauthenticated-access"
SERVICES = ["cognito-identity"]


def _assert_identity_id(ctx, value) -> None:
    """An identity id is ``<region>:<lowercase hex GUID>``, at most 55 characters."""
    assert isinstance(value, str) and len(value) <= 55 and re.fullmatch(
        rf"{re.escape(ctx.region)}:[0-9a-f-]+", value), (
        f"the identity id has the wrong form ({len(str(value))} characters)"
    )


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _guest_refusal(ci, identity_id: str, budget_s: float) -> tuple[str, str]:
    """GetOpenIdToken for the guest, repeated until the disallow setting refuses it."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ci.get_open_id_token(IdentityId=identity_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the guest was still served a token after {budget_s:.0f}s")
        time.sleep(1.0)


def _pool_logins(ci, pool_id: str, identity_id: str) -> list[str]:
    """The Logins ListIdentities reports for ``identity_id``, reading every page."""
    token = None
    while True:
        kwargs = {"IdentityPoolId": pool_id, "MaxResults": 60}
        if token:
            kwargs["NextToken"] = token
        page = ci.list_identities(**kwargs)
        for item in page.get("Identities", []):
            if item["IdentityId"] == identity_id:
                return sorted(item.get("Logins", []))
        token = page.get("NextToken")
        if not token:
            raise AssertionError("ListIdentities does not list the upgraded identity")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """While a pool disallows guests, an earlier guest identity is refused a guest token but is
    still upgraded in place by a developer login, which then resolves to that same identity.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/developer-authenticated-identities.html
    """
    ci = ctx.client("cognito-identity")
    left = ctx.time_left()
    budget = 60.0 if left is None else max(10.0, min(60.0, left / 4))
    provider = f"login.sim2real.{uuid.uuid4().hex[:12]}"
    user = f"member-{uuid.uuid4().hex[:16]}"
    name = ctx.unique_name("sim2real-ci-upgrade-")

    pool_id = ci.create_identity_pool(
        IdentityPoolName=name, AllowUnauthenticatedIdentities=True,
        DeveloperProviderName=provider, IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))
    guest = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
    _assert_identity_id(ctx, guest)
    served = ci.get_open_id_token(IdentityId=guest)
    assert served["IdentityId"] == guest, "the guest token names a different identity"
    guest_parts = served["Token"].split(".")
    assert len(guest_parts) == 3 and all(guest_parts), (
        "the guest token served while guests are allowed is not a three-part JWT"
    )

    ci.update_identity_pool(
        IdentityPoolId=pool_id, IdentityPoolName=name, AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider)
    refused = _guest_refusal(ci, guest, budget)
    assert refused == (
        "NotAuthorizedException", "Unauthenticated access is not supported for this identity pool."
    ), f"the stranded guest was refused with {refused!r}"

    upgraded = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, IdentityId=guest, Logins={provider: user})
    assert upgraded["IdentityId"] == guest, (
        "the developer login was placed on a new identity instead of the stranded guest"
    )
    parts = upgraded["Token"].split(".")
    assert len(parts) == 3 and all(parts), "the developer token is not a three-part JWT"

    described = ci.describe_identity(IdentityId=guest)
    assert described.get("Logins", []) == [provider], (
        f"the upgraded identity lists {described.get('Logins')!r}, expected [{provider!r}]"
    )
    listed = _pool_logins(ci, pool_id, guest)
    assert listed == [provider], f"ListIdentities reports logins {listed!r} for the identity"
    found = ci.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier=user, MaxResults=10)
    assert found["IdentityId"] == guest, "the developer user resolves to a different identity"

    # Signing the user in again without naming an identity returns the upgraded one.
    repeat = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: user})
    assert repeat["IdentityId"] == guest, "a repeat developer sign-in minted a different identity"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
