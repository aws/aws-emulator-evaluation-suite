"""developer-token-principal-tags-claim-follows-each-issue."""
from __future__ import annotations

import base64
import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "developer-token-principal-tags-claim-follows-each-issue"
GROUP = "developer-identity"
SERVICES = ["cognito-identity"]

_ID_RE = r"[\w-]+:[0-9a-f-]+"
_TAGS_CLAIM = "https://aws.amazon.com/tags"


def _claims(token: str) -> dict:
    """The JSON payload of a compact JWT."""
    parts = token.split(".")
    assert len(parts) == 3, f"token has {len(parts)} dot-separated parts, expected 3"
    body = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(body))


def _drop_pool(ci, pool_id: str):
    def undo() -> None:
        try:
            ci.delete_identity_pool(IdentityPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A developer token carries the PrincipalTags of the request that issued it as principal_tags,
    so a later issue for the same user replaces them and an issue without tags carries none.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/developer-authenticated-identities.html
    """
    ci = ctx.client("cognito-identity")
    provider = "login.tagcheck.example"
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_tagclaim_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_drop_pool(ci, pool_id))
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]+", pool_id), f"pool id {pool_id!r}"

    user = ctx.unique_name("member-")
    first = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id,
        Logins={provider: user},
        PrincipalTags={"team": "blue", "tier": "gold"},
    )
    identity_id = first["IdentityId"]
    assert re.fullmatch(_ID_RE, identity_id), f"identity id {identity_id!r} does not match its pattern"
    c1 = _claims(first["Token"])
    assert c1.get("sub") == identity_id, f"sub {c1.get('sub')!r} is not the issued identity"
    assert c1.get("aud") == pool_id, f"aud {c1.get('aud')!r} is not the pool"
    assert "authenticated" in c1.get("amr", []), f"amr {c1.get('amr')!r} lacks 'authenticated'"
    assert c1.get(_TAGS_CLAIM) == {"principal_tags": {"team": ["blue"], "tier": ["gold"]}}, (
        f"first token tag claim was {c1.get(_TAGS_CLAIM)!r}, expected team=blue and tier=gold"
    )

    second = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id,
        IdentityId=identity_id,
        Logins={provider: user},
        PrincipalTags={"team": "red"},
    )
    assert second["IdentityId"] == identity_id, (
        "a repeat issue for the same user returned another identity"
    )
    c2 = _claims(second["Token"])
    assert c2.get(_TAGS_CLAIM) == {"principal_tags": {"team": ["red"]}}, (
        f"second token tag claim was {c2.get(_TAGS_CLAIM)!r}, expected only team=red"
    )

    third = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, IdentityId=identity_id, Logins={provider: user}
    )
    c3 = _claims(third["Token"])
    assert c3.get("sub") == identity_id, f"third token sub {c3.get('sub')!r} is not the identity"
    assert _TAGS_CLAIM not in c3, (
        f"a token issued without PrincipalTags still carried {c3.get(_TAGS_CLAIM)!r}"
    )

    looked = ci.lookup_developer_identity(
        IdentityPoolId=pool_id, IdentityId=identity_id, MaxResults=10
    )
    assert looked.get("DeveloperUserIdentifierList") == [user], (
        f"the identity maps to {looked.get('DeveloperUserIdentifierList')!r}, expected only the one user"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
