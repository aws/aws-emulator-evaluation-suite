"""developer-sign-in-after-unlink-mints-a-new-identity-and-forbids-the-old."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "developer-sign-in-after-unlink-mints-a-new-identity-and-forbids-the-old"
GROUP = "developer-identities"
SERVICES = ["cognito-identity"]

_PROVIDER = "login.examplecorp.staff"
_MEMBER = "richard.roe"


def _subject(token: str) -> str:
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))["sub"]


def _of_identity_form(ctx, identity_id: str) -> str:
    """``identity_id`` once it has the <region>:<uuid> form; any other form fails the check."""
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", identity_id), (
        f"an identity id of length {len(identity_id)} is not <region>:<uuid>"
    )
    return identity_id


def _refusal(fn) -> tuple[str, str]:
    """(code, message) ``fn`` was refused with; a success fails the check with what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(answer)}")


def _until(read, ready, what: str, budget_s: float = 30.0):
    """Re-read until ``ready(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {value!r}")
        time.sleep(1.0)


def _listed(ci, pool_id: str, hide_disabled: bool) -> set[str]:
    out: set[str] = set()
    kwargs = {"IdentityPoolId": pool_id, "MaxResults": 60, "HideDisabled": hide_disabled}
    while True:
        page = ci.list_identities(**kwargs)
        out |= {entry["IdentityId"] for entry in page["Identities"]}
        token = page.get("NextToken")
        if not token:
            return out
        kwargs["NextToken"] = token


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """After an unlink the old identity is DISABLED, hidden, and refused a sign-in that names it; the
    identifier's next sign-in mints a new identity, and naming the old one then resolves to the new.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real-relink-"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=_PROVIDER,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]

    def _remove_pool() -> None:
        try:
            ci.delete_identity_pool(IdentityPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_remove_pool)

    def sign_in(**named) -> dict:
        return ci.get_open_id_token_for_developer_identity(
            IdentityPoolId=pool_id, Logins={_PROVIDER: _MEMBER}, **named
        )

    first = sign_in()
    old_id = _of_identity_form(ctx, first["IdentityId"])
    assert _subject(first["Token"]) == old_id, "the first token names another subject"
    named_before = sign_in(IdentityId=old_id)["IdentityId"]
    assert named_before == old_id, "a sign-in naming the linked identity answered for another"
    mapped = ci.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier=_MEMBER, MaxResults=10
    )["IdentityId"]
    assert mapped == old_id, "before the unlink the identifier maps to another identity"

    ci.unlink_developer_identity(
        IdentityId=old_id,
        IdentityPoolId=pool_id,
        DeveloperProviderName=_PROVIDER,
        DeveloperUserIdentifier=_MEMBER,
    )
    old_logins = _until(
        lambda: ci.describe_identity(IdentityId=old_id).get("Logins", []),
        lambda logins: logins == ["DISABLED"],
        "the unlinked identity never read as DISABLED",
    )
    assert old_logins == ["DISABLED"], f"the unlinked identity lists logins {old_logins!r}"
    got = _refusal(lambda: sign_in(IdentityId=old_id))
    want = (
        "NotAuthorizedException",
        "Logins don't match. Please include at least one valid login for this identity or identity pool.",
    )
    assert got == want, f"a sign-in naming the unlinked identity answered {got!r}"

    second = sign_in()
    new_id = _of_identity_form(ctx, second["IdentityId"])
    assert new_id != old_id, "signing in after the unlink returned the unlinked identity"
    assert _subject(second["Token"]) == new_id, "the new token names another subject"
    assert sign_in()["IdentityId"] == new_id, "a repeat sign-in left the newly minted identity"

    remapped = ci.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier=_MEMBER, MaxResults=10
    )
    assert remapped["IdentityId"] == new_id, "the identifier maps to another identity after re-login"
    assert remapped["DeveloperUserIdentifierList"] == [_MEMBER], (
        f"the new identity holds identifiers {remapped['DeveloperUserIdentifierList']!r}"
    )
    new_logins = _until(
        lambda: ci.describe_identity(IdentityId=new_id).get("Logins", []),
        lambda logins: logins == [_PROVIDER],
        "the new identity never listed the developer provider",
    )
    assert new_logins == [_PROVIDER], f"the new identity lists logins {new_logins!r}"

    named_after = sign_in(IdentityId=old_id)["IdentityId"]
    assert named_after == new_id, "a sign-in naming the unlinked identity did not reach the new one"

    visible = _until(
        lambda: _listed(ci, pool_id, hide_disabled=True),
        lambda ids: new_id in ids,
        "the new identity never listed among enabled identities",
    )
    assert old_id not in visible, "the DISABLED identity is listed with HideDisabled set"
    everything = _until(
        lambda: _listed(ci, pool_id, hide_disabled=False),
        lambda ids: {old_id, new_id} <= ids,
        "the pool never listed both identities with HideDisabled unset",
    )
    assert everything == {old_id, new_id}, f"the pool lists {len(everything)} identities, not 2"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
