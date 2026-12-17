"""developer-identifiers-differing-in-case-or-whitespace-mint-separate-identities."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "developer-identifiers-differing-in-case-or-whitespace-mint-separate-identities"
GROUP = "developer-identities"
SERVICES = ["cognito-identity"]

_PROVIDER = "login.anycompany.members"
_BASE = "JaneDoe"
_VARIANTS = ("janedoe", "JANEDOE", " JaneDoe", "JaneDoe ")


def _payload(token: str) -> dict:
    """The decoded claims segment of a JWT."""
    body = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _drop_pool(ci, pool_id: str):
    def _undo() -> None:
        try:
            ci.delete_identity_pool(IdentityPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _undo


def _identity_id(ctx, value: str) -> str:
    """``value`` when it has the region:uuid form of an identity id; the check fails otherwise."""
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", value), (
        f"identity id of length {len(value)} is not of the form <region>:<uuid>"
    )
    return value


def _logins_once_settled(ci, identity_id: str, want: list[str]) -> list[str]:
    """DescribeIdentity logins, re-read for up to 30 s until they equal ``want``."""
    deadline = time.monotonic() + 30.0
    while True:
        logins = ci.describe_identity(IdentityId=identity_id).get("Logins", [])
        if logins == want or time.monotonic() > deadline:
            return logins
        time.sleep(1.0)


def _pool_identities(ci, pool_id: str) -> set[str]:
    """Every identity id the pool lists, across pages."""
    seen: set[str] = set()
    kwargs = {"IdentityPoolId": pool_id, "MaxResults": 60}
    while True:
        page = ci.list_identities(**kwargs)
        seen.update(item["IdentityId"] for item in page["Identities"])
        if not page.get("NextToken"):
            return seen
        kwargs["NextToken"] = page["NextToken"]


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An identifier no identity holds gets a new identity of its own: identifiers that differ from a
    linked one only in letter case or surrounding spaces each mint a distinct identity and token.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real-devcase-"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=_PROVIDER,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_drop_pool(ci, pool_id))

    def sign_in(identifier: str) -> dict:
        return ci.get_open_id_token_for_developer_identity(
            IdentityPoolId=pool_id, Logins={_PROVIDER: identifier}
        )

    base_id = _identity_id(ctx, sign_in(_BASE)["IdentityId"])
    again = sign_in(_BASE)["IdentityId"]
    assert again == base_id, "a second sign-in with the same identifier resolved to another identity"

    minted = {_BASE: base_id}
    for identifier in _VARIANTS:
        answer = sign_in(identifier)
        identity_id = _identity_id(ctx, answer["IdentityId"])
        claims = _payload(answer["Token"])
        assert claims["sub"] == identity_id, (
            f"token for {identifier!r} names a subject other than the identity returned with it"
        )
        assert claims["aud"] == pool_id, f"token for {identifier!r} has audience {claims['aud']!r}"
        assert claims["amr"] == ["authenticated", _PROVIDER, f"{_PROVIDER}:{pool_id}:{identifier}"], (
            f"token for {identifier!r} carries amr {claims['amr']!r}"
        )
        minted[identifier] = identity_id

    distinct = set(minted.values())
    assert len(distinct) == len(minted), (
        f"{len(minted)} identifiers resolved to only {len(distinct)} identities"
    )

    for identifier, identity_id in minted.items():
        found = ci.lookup_developer_identity(
            IdentityPoolId=pool_id, DeveloperUserIdentifier=identifier, MaxResults=10
        )
        assert found["IdentityId"] == identity_id, (
            f"LookupDeveloperIdentity for {identifier!r} resolved to another identity"
        )
        assert found["DeveloperUserIdentifierList"] == [identifier], (
            f"identity for {identifier!r} holds identifiers {found['DeveloperUserIdentifierList']!r}"
        )
        logins = _logins_once_settled(ci, identity_id, [_PROVIDER])
        assert logins == [_PROVIDER], f"identity for {identifier!r} lists logins {logins!r}"

    deadline = time.monotonic() + 30.0
    while True:
        listed = _pool_identities(ci, pool_id)
        if listed == distinct or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert listed == distinct, (
        f"the pool lists {len(listed)} identities; {len(distinct)} were minted, "
        f"{len(listed & distinct)} of them listed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
