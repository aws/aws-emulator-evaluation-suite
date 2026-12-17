"""deleted-developer-identity-releases-its-user-to-a-fresh-identity."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-developer-identity-releases-its-user-to-a-fresh-identity"
GROUP = "developer-identities"
SERVICES = ["cognito-identity"]

_PROVIDER = "login.example.release"
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _assert_regional_id(ctx, value: str, what: str) -> None:
    """An identity pool id and an identity id are both ``<region>:<uuid>``."""
    assert isinstance(value, str) and re.fullmatch(f"{re.escape(ctx.region)}:{_UUID}", value), (
        f"the {what} is not <region>:<uuid>: {value!r}"
    )


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the ClientError ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _once_refused(fn, budget_s: float) -> tuple[str, str]:
    """(Code, Message) of the first refusal of ``fn``; a delete settles before reads see it."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            answer = fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"still answered {answer!r} {budget_s:.0f}s after DeleteIdentities")
        time.sleep(1.5)


def _listed_ids(ci, pool_id: str) -> set[str]:
    ids: set[str] = set()
    kwargs = {"IdentityPoolId": pool_id, "MaxResults": 60}
    while True:
        page = ci.list_identities(**kwargs)
        ids.update(i["IdentityId"] for i in page["Identities"])
        if not page.get("NextToken"):
            return ids
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteIdentities releases a developer user's mapping: lookups of the user are refused, and
    the user's next developer login mints a new identity that the lookup then resolves.

    Reference: https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_DeleteIdentities.html
    """
    ci = ctx.client("cognito-identity")
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real-release-"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=_PROVIDER,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id))
    _assert_regional_id(ctx, pool_id, "identity pool id")

    user = ctx.unique_name("member-")
    first = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={_PROVIDER: user}
    )["IdentityId"]
    _assert_regional_id(ctx, first, "first identity id")
    mapped = ci.lookup_developer_identity(IdentityPoolId=pool_id, DeveloperUserIdentifier=user, MaxResults=1)
    assert mapped["IdentityId"] == first, (
        f"before the delete the user resolves to an identity other than the one minted: {mapped!r}"
    )

    unprocessed = ci.delete_identities(IdentityIdsToDelete=[first])["UnprocessedIdentityIds"]
    assert unprocessed == [], f"DeleteIdentities left {unprocessed!r} unprocessed"

    gone = _once_refused(lambda: ci.describe_identity(IdentityId=first), 60.0)
    assert gone == ("ResourceNotFoundException", f"Identity '{first}' not found."), (
        f"DescribeIdentity of the deleted identity was answered {gone!r}"
    )
    unmapped = _once_refused(
        lambda: ci.lookup_developer_identity(IdentityPoolId=pool_id, DeveloperUserIdentifier=user, MaxResults=1),
        60.0,
    )
    assert unmapped == ("NotAuthorizedException", "You do not have access to this identity"), (
        f"LookupDeveloperIdentity of the released user was answered {unmapped!r}"
    )

    second = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={_PROVIDER: user}
    )["IdentityId"]
    _assert_regional_id(ctx, second, "new identity id")
    assert second != first, "the released user's next login reused the deleted identity id"

    remapped = ci.lookup_developer_identity(IdentityPoolId=pool_id, DeveloperUserIdentifier=user, MaxResults=1)
    assert remapped["IdentityId"] == second, (
        f"the user resolves to {remapped['IdentityId']!r}, not the identity its new login minted"
    )
    assert remapped["DeveloperUserIdentifierList"] == [user], (
        f"the new identity lists developer users {remapped['DeveloperUserIdentifierList']!r}"
    )
    described = ci.describe_identity(IdentityId=second)
    assert described["Logins"] == [_PROVIDER], f"the new identity carries logins {described['Logins']!r}"

    deadline = time.monotonic() + 60.0
    while True:
        listed = _listed_ids(ci, pool_id)
        if second in listed and first not in listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListIdentities never showed the new identity without the deleted one: "
                f"new listed={second in listed}, deleted listed={first in listed}"
            )
        time.sleep(1.5)

    stale = _refusal(lambda: ci.describe_identity(IdentityId=first))
    assert stale == ("ResourceNotFoundException", f"Identity '{first}' not found."), (
        f"the deleted identity came back after the user's new login: {stale!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
