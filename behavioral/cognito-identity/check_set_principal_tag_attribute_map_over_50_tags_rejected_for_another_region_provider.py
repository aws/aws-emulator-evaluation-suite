"""set-principal-tag-attribute-map-over-50-tags-rejected-for-another-region-provider."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-principal-tag-attribute-map-over-50-tags-rejected-for-another-region-provider"
GROUP = "negative-classes"
SERVICES = ["cognito-identity"]

_HEAD = "1 validation error detected: Value '{"
_TAIL = (
    "}' at 'principalTags' failed to satisfy constraint: "
    "Member must have length less than or equal to 50"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _echoed_map(message: str) -> dict[str, str] | None:
    """The ``key=value`` pairs the message echoes between its fixed text, or None if it does not."""
    if not (message.startswith(_HEAD) and message.endswith(_TAIL)):
        return None
    inner = message[len(_HEAD) : len(message) - len(_TAIL)]
    pairs = {}
    for item in inner.split(", "):
        key, sep, value = item.partition("=")
        if not sep or key in pairs:
            return None
        pairs[key] = value
    return pairs


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """SetPrincipalTagAttributeMap for another region's user pool refuses 51 tags (maximum 50).

    The ValidationException echoes every tag it was sent and the stored map is kept; 50 tags
    mapped to sub are accepted and GetPrincipalTagAttributeMap reads them all back.
    """
    identity = ctx.client("cognito-identity")
    # A user pool provider in a region other than the identity pool's own.
    other = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    provider = f"cognito-idp.{other}.amazonaws.com/{other}_Example01"
    pool_id = identity.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_tagcap_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{"ProviderName": provider,
                                   "ClientId": "exampleclientid0123456789",
                                   "ServerSideTokenCheck": False}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    at_limit = {f"tag{i}": "sub" for i in range(50)}
    accepted = identity.set_principal_tag_attribute_map(
        IdentityPoolId=pool_id, IdentityProviderName=provider, UseDefaults=False,
        PrincipalTags=at_limit)
    assert (accepted["PrincipalTags"], accepted["UseDefaults"]) == (at_limit, False), (
        f"50 tags answered {len(accepted.get('PrincipalTags', {}))} tags, "
        f"UseDefaults={accepted.get('UseDefaults')!r}"
    )

    over = {f"tag{i}": "sub" for i in range(51)}
    try:
        answer = identity.set_principal_tag_attribute_map(
            IdentityPoolId=pool_id, IdentityProviderName=provider, UseDefaults=False,
            PrincipalTags=over)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError(f"SetPrincipalTagAttributeMap with 51 tags was accepted: {answer!r}")
    assert code == "ValidationException", f"51 tags were refused with {code!r}: {message[:300]!r}"
    # AWS echoes the map in an order of its own: the text around it is exact, the entries unordered.
    assert message.startswith(_HEAD) and message.endswith(_TAIL), (
        f"the refusal does not read {_HEAD!r}<entries>{_TAIL!r}; it reads {message[:300]!r}"
    )
    echoed = _echoed_map(message)
    assert echoed is not None, (
        f"the echoed entries do not parse as key=value pairs: {message[:300]!r}"
    )
    assert echoed == over, (
        f"the refusal echoes {len(echoed)} entries, of which "
        f"{sum(1 for k, v in echoed.items() if over.get(k) == v)} match the 51 sent"
    )

    stored = identity.get_principal_tag_attribute_map(
        IdentityPoolId=pool_id, IdentityProviderName=provider)
    kept = stored.get("PrincipalTags", {})
    assert (kept, stored["UseDefaults"]) == (at_limit, False), (
        f"after the refusal the provider holds {len(kept)} tags, of which "
        f"{sum(1 for k, v in kept.items() if at_limit.get(k) == v)} are the 50 set, "
        f"UseDefaults={stored.get('UseDefaults')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
