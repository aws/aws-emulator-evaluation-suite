"""guest-identity-tokens-rejected-while-the-pool-disallows-guests."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guest-identity-tokens-rejected-while-the-pool-disallows-guests"
GROUP = "unauthenticated-access"
SERVICES = ["cognito-identity"]

_GUESTS_OFF = (
    "NotAuthorizedException",
    "Unauthenticated access is not supported for this identity pool.",
)


def _assert_identity_id(ctx, value) -> None:
    """An identity id is ``<region>:<lowercase hex GUID>``, at most 55 characters."""
    assert isinstance(value, str) and len(value) <= 55 and re.fullmatch(
        rf"{re.escape(ctx.region)}:[0-9a-f-]+", value), (
        f"the identity id has the wrong form ({len(str(value))} characters)"
    )


def _assert_token(token) -> None:
    """An OpenID token is a JWT: three non-empty dot-separated parts."""
    parts = token.split(".") if isinstance(token, str) else []
    assert len(parts) == 3 and all(parts), "the OpenID token is not a three-part JWT"


def _outcome(call):
    """('ok', response) or (code, message) for one call."""
    try:
        return "ok", call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _until(call, done, budget_s: float):
    """Repeat ``call`` until ``done(outcome)``; the setting change may take a moment to apply."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _outcome(call)
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"still answered {got[0]!r} after {budget_s:.0f}s")
        time.sleep(1.0)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _set_guests(ci, pool_id: str, name: str, allowed: bool) -> None:
    ci.update_identity_pool(
        IdentityPoolId=pool_id, IdentityPoolName=name, AllowUnauthenticatedIdentities=allowed)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A guest identity issued earlier is refused tokens and credentials once its pool disallows
    unauthenticated access, keeps existing, and is served again under the same id when re-allowed.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    left = ctx.time_left()
    budget = 60.0 if left is None else max(10.0, min(60.0, left / 4))
    name = ctx.unique_name("sim2real-ci-guests-")

    pool_id = ci.create_identity_pool(
        IdentityPoolName=name, AllowUnauthenticatedIdentities=True,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    guest = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
    _assert_identity_id(ctx, guest)
    first = ci.get_open_id_token(IdentityId=guest)
    assert first["IdentityId"] == guest, "the guest token named a different identity"
    _assert_token(first["Token"])

    _set_guests(ci, pool_id, name, False)
    stored = ci.describe_identity_pool(IdentityPoolId=pool_id)
    assert stored["AllowUnauthenticatedIdentities"] is False, (
        f"the pool reads AllowUnauthenticatedIdentities={stored['AllowUnauthenticatedIdentities']!r}"
    )

    token = _until(lambda: ci.get_open_id_token(IdentityId=guest),
                   lambda got: got[0] != "ok", budget)
    assert token == _GUESTS_OFF, f"GetOpenIdToken for the guest answered {token!r}"
    # The pool has no roles, so this refusal also shows the guest check runs before role lookup.
    creds = _outcome(lambda: ci.get_credentials_for_identity(IdentityId=guest))
    assert creds == _GUESTS_OFF, f"GetCredentialsForIdentity for the guest answered {creds[0]!r}"

    kept = ci.describe_identity(IdentityId=guest)
    assert kept["IdentityId"] == guest, "the guest identity should still exist while refused"
    assert kept.get("Logins", []) == [], f"the guest gained logins {kept.get('Logins')!r}"

    _set_guests(ci, pool_id, name, True)
    restored = ci.describe_identity_pool(IdentityPoolId=pool_id)
    assert restored["AllowUnauthenticatedIdentities"] is True, (
        f"the pool reads AllowUnauthenticatedIdentities={restored['AllowUnauthenticatedIdentities']!r} after re-allowing"
    )
    again = _until(lambda: ci.get_open_id_token(IdentityId=guest),
                   lambda got: got[0] == "ok", budget)
    assert again[1]["IdentityId"] == guest, "re-allowing guests served a different identity"
    _assert_token(again[1]["Token"])
    no_roles = _outcome(lambda: ci.get_credentials_for_identity(IdentityId=guest))
    assert no_roles == (
        "InvalidIdentityPoolConfigurationException",
        "Invalid identity pool configuration. Check assigned IAM roles for this pool.",
    ), f"with guests re-allowed and no roles, GetCredentialsForIdentity answered {no_roles!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
