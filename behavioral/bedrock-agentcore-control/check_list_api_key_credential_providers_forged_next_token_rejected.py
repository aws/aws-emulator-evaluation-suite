"""list-api-key-credential-providers-forged-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-api-key-credential-providers-forged-next-token-rejected"
GROUP = "identity"
SERVICES = ["bedrock-agentcore-control"]

_FORGED = "bm90LWEtdG9rZW4tdGhpcy1jYWxsZXItd2FzLWhhbmRlZA"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _all_names(client, deadline: float) -> set:
    """Every provider name the listing holds, walked 100 per page until no nextToken remains."""
    names: set = set()
    kwargs = {"maxResults": 100}
    while True:
        page = client.list_api_key_credential_providers(**kwargs)
        names.update(item["name"] for item in page["credentialProviders"])
        token = page.get("nextToken")
        if not token:
            return names
        if time.monotonic() > deadline:
            raise AssertionError("ListApiKeyCredentialProviders kept returning nextToken past the wait")
        kwargs["nextToken"] = token


def _await_listed(ctx, client, wanted: set) -> set:
    """Poll, within the remaining budget, until every name in ``wanted`` lists; return all names."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 45.0)))
    while True:
        names = _all_names(client, deadline)
        if wanted <= names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"created providers never listed: missing {sorted(wanted - names)!r}")
        time.sleep(2)


def _error(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A nextToken that ListApiKeyCredentialProviders issued continues the listing, while a
    token it never issued is refused with ValidationException instead of restarting the list.
    """
    client = ctx.client("bedrock-agentcore-control")
    names = [ctx.unique_name("sim2real-akpg-") for _ in range(2)]
    for name in names:
        client.create_api_key_credential_provider(
            name=name, apiKey=f"value-for-{name}", tags={"sim2real": CHECK}
        )
        ctx.on_cleanup(
            _teardown(
                lambda n=name: client.delete_api_key_credential_provider(name=n),
                "ResourceNotFoundException",
            )
        )

    listed = _await_listed(ctx, client, set(names))

    first = client.list_api_key_credential_providers(maxResults=1)
    assert len(first["credentialProviders"]) == 1, (
        f"maxResults=1 returned {len(first['credentialProviders'])} items"
    )
    token = first.get("nextToken")
    assert isinstance(token, str) and token, (
        f"with at least two providers, a one-item page carried nextToken {token!r}"
    )
    issued = client.list_api_key_credential_providers(maxResults=1, nextToken=token)
    assert len(issued["credentialProviders"]) == 1, (
        f"the issued token's page returned {len(issued['credentialProviders'])} items"
    )
    paged = [first["credentialProviders"][0]["name"], issued["credentialProviders"][0]["name"]]
    assert paged[0] != paged[1], "following the issued nextToken repeated the first page's item"
    assert set(paged) <= listed, (
        f"{len(set(paged) - listed)} paged name(s) are not providers the full listing holds"
    )

    got = _error(lambda: client.list_api_key_credential_providers(maxResults=1, nextToken=_FORGED))
    assert got == ("ValidationException", "Pagination token is invalid"), f"a forged nextToken answered {got!r}"

    again = client.list_api_key_credential_providers(maxResults=1, nextToken=token)
    assert len(again["credentialProviders"]) == 1, (
        f"the issued token's page returned {len(again['credentialProviders'])} items after the refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
