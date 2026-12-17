"""developer-principal-tag-value-over-256-characters-rejected."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "developer-principal-tag-value-over-256-characters-rejected"
GROUP = "developer-identity"
SERVICES = ["cognito-identity"]

_LIMIT = 256
_TAGS_CLAIM = "https://aws.amazon.com/tags"


def _refusal(fn) -> tuple[str, str]:
    """The (Code, Message) ``fn`` is refused with; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _payload(token: str) -> dict:
    """The JSON payload of a compact JWT."""
    seg = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


def _drop_pool(ci, pool_id: str):
    def undo() -> None:
        try:
            ci.delete_identity_pool(IdentityPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PrincipalTags value of 257 characters is refused with ValidationException and registers no
    identity, while a 256-character value is accepted and reaches the token's tag claim intact.
    """
    ci = ctx.client("cognito-identity")
    provider = "login.tagbound.example"
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_tagbound_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_drop_pool(ci, pool_id))

    at_limit = "a" * _LIMIT
    ok_user = ctx.unique_name("edge-")
    ok = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: ok_user}, PrincipalTags={"dept": at_limit}
    )
    claim = _payload(ok["Token"]).get(_TAGS_CLAIM)
    assert claim == {"principal_tags": {"dept": [at_limit]}}, (
        f"a {_LIMIT}-character tag value reached the token as {claim!r}"
    )

    over = "a" * (_LIMIT + 1)
    refused_user = ctx.unique_name("over-")
    got = _refusal(
        lambda: ci.get_open_id_token_for_developer_identity(
            IdentityPoolId=pool_id, Logins={provider: refused_user}, PrincipalTags={"dept": over}
        )
    )
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{{dept={over}}}' at 'principalTags' failed to satisfy "
        f"constraint: Map value must satisfy constraint: [Member must have length less than or "
        f"equal to {_LIMIT}, Member must have length greater than or equal to 1]",
    ), f"a {_LIMIT + 1}-character tag value was answered {got!r}"

    absent = _refusal(
        lambda: ci.lookup_developer_identity(
            IdentityPoolId=pool_id, DeveloperUserIdentifier=refused_user, MaxResults=10
        )
    )
    assert absent == ("NotAuthorizedException", "You do not have access to this identity"), (
        f"looking up the refused user gave {absent!r}; the refused call must register nothing"
    )
    kept = ci.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier=ok_user, MaxResults=10
    )
    assert kept.get("IdentityId") == ok["IdentityId"], (
        "the accepted user resolves to a different identity than the one issued"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
