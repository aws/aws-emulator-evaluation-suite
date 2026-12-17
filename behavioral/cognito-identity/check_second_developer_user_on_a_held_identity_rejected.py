"""second-developer-user-on-a-held-identity-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-developer-user-on-a-held-identity-rejected"
GROUP = "developer-logins"
SERVICES = ["cognito-identity"]


def _assert_identity_id(ctx, value) -> None:
    """An identity id is ``<region>:<lowercase hex GUID>``, at most 55 characters."""
    assert isinstance(value, str) and len(value) <= 55 and re.fullmatch(
        rf"{re.escape(ctx.region)}:[0-9a-f-]+", value), (
        f"the identity id has the wrong form ({len(str(value))} characters)"
    )


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an unexpected success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer.get('IdentityId')!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An identity that holds one developer user refuses a second user of the same provider, leaving
    that user unregistered; the held user re-signs to it and the second user gets its own identity.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/developer-authenticated-identities.html
    """
    ci = ctx.client("cognito-identity")
    provider = f"login.sim2real.{uuid.uuid4().hex[:12]}"
    held = f"holder-{uuid.uuid4().hex[:16]}"
    second = f"second-{uuid.uuid4().hex[:16]}"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real-ci-seconduser-"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    owner = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: held})["IdentityId"]
    _assert_identity_id(ctx, owner)

    # Positive control: the held user re-signs to its identity when that identity is named.
    again = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, IdentityId=owner, Logins={provider: held})
    assert again["IdentityId"] == owner, "the held user re-signed to a different identity"

    got = _refusal(lambda: ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, IdentityId=owner, Logins={provider: second}))
    assert got == (
        "NotAuthorizedException",
        "Logins don't match. Please include at least one valid login for this identity or identity pool.",
    ), f"a second developer user on the held identity answered {got!r}"

    absent = _refusal(lambda: ci.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier=second, MaxResults=10))
    assert absent == ("NotAuthorizedException", "You do not have access to this identity"), (
        f"the refused user must stay unregistered, lookup answered {absent!r}"
    )
    owned = ci.lookup_developer_identity(IdentityPoolId=pool_id, IdentityId=owner, MaxResults=10)
    assert owned.get("DeveloperUserIdentifierList") == [held], (
        f"the identity should hold only {held!r}, it holds {owned.get('DeveloperUserIdentifierList')!r}"
    )

    # Legal neighbour: the same user signed in without naming an identity gets a new one.
    fresh = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: second})["IdentityId"]
    _assert_identity_id(ctx, fresh)
    assert fresh != owner, "the second user was placed on the held identity"
    found = ci.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier=second, MaxResults=10)
    assert found["IdentityId"] == fresh, "the second user resolves to a different identity"
    still = ci.lookup_developer_identity(IdentityPoolId=pool_id, IdentityId=owner, MaxResults=10)
    assert still.get("DeveloperUserIdentifierList") == [held], (
        f"the held identity changed to {still.get('DeveloperUserIdentifierList')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
