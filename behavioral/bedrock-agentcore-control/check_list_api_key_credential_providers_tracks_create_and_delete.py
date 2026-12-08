"""list-api-key-credential-providers-tracks-create-and-delete."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-api-key-credential-providers-tracks-create-and-delete"
GROUP = "identity"
SERVICES = ["bedrock-agentcore-control"]

_PROVIDER_ARN = re.compile(
    r"^arn:(aws|aws-us-gov):bedrock-agentcore:[A-Za-z0-9-]{1,64}:[0-9]{12}:token-vault/[a-zA-Z0-9-.]+"
    r"/apikeycredentialprovider/[a-zA-Z0-9-.]+$"
)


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


def _wait_s(ctx, cap: float = 120.0) -> float:
    """Seconds a poll may take: the check's remaining budget less a cleanup margin, floored."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(10.0, min(cap, left - 45.0))


def _listed(client, present: set, absent: set, deadline: float) -> dict:
    """Providers by name, paged 100 at a time; stops early once ``present`` are all seen while
    nothing is awaited absent, so the walk does not depend on how many others the account holds.
    """
    seen: dict = {}
    kwargs = {"maxResults": 100}
    while True:
        page = client.list_api_key_credential_providers(**kwargs)
        for item in page["credentialProviders"]:
            seen[item["name"]] = item
        token = page.get("nextToken")
        if not token or (not absent and present <= set(seen)):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError("ListApiKeyCredentialProviders kept returning nextToken past the wait")
        kwargs["nextToken"] = token


def _poll_listing(ctx, client, present: set, absent: set) -> dict:
    """Poll the listing until every name in ``present`` is in it and none in ``absent`` is."""
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        seen = _listed(client, present, absent, deadline)
        if present <= set(seen) and not (absent & set(seen)):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"listing never converged: missing {sorted(present - set(seen))!r}, "
                f"still listed {sorted(absent & set(seen))!r}"
            )
        time.sleep(2)


def _error(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _create(ctx, client, name: str) -> dict:
    created = client.create_api_key_credential_provider(
        name=name, apiKey=f"value-for-{name}", tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(
        _teardown(
            lambda n=name: client.delete_api_key_credential_provider(name=n),
            "ResourceNotFoundException",
        )
    )
    assert created["name"] == name, f"create echoed name {created['name']!r}, sent {name!r}"
    arn = created["credentialProviderArn"]
    assert _PROVIDER_ARN.match(arn), f"credentialProviderArn has an unexpected shape: {arn!r}"
    assert arn.endswith(f"/apikeycredentialprovider/{name}"), f"ARN does not end in the name: {arn!r}"
    assert arn.split(":")[3:5] == [ctx.region, ctx.account], (
        f"ARN region/account fields are {arn.split(':')[3:5]!r}, expected the caller's"
    )
    secret = created["apiKeySecretArn"]["secretArn"]
    secret_shape = rf"^arn:(aws|aws-us-gov):secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:.+$"
    assert re.match(secret_shape, secret), (
        f"apiKeySecretArn.secretArn has an unexpected shape (len {len(secret)})"
    )
    return created


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListApiKeyCredentialProviders lists each provider the caller created with the ARN and
    timestamps Get reports, and drops exactly the deleted one while its sibling stays listed.
    """
    client = ctx.client("bedrock-agentcore-control")
    first = ctx.unique_name("sim2real-akcp-a-")
    second = ctx.unique_name("sim2real-akcp-b-")
    made = {first: _create(ctx, client, first), second: _create(ctx, client, second)}

    seen = _poll_listing(ctx, client, present={first, second}, absent=set())
    for name, created in made.items():
        item = seen[name]
        assert set(item) == {"name", "credentialProviderArn", "createdTime", "lastUpdatedTime"}, (
            f"list item for {name!r} carries members {sorted(item)!r}"
        )
        assert item["credentialProviderArn"] == created["credentialProviderArn"], (
            f"listed ARN for {name!r} differs from the one create returned"
        )
        got = client.get_api_key_credential_provider(name=name)
        assert got["credentialProviderArn"] == item["credentialProviderArn"], (
            f"Get and List disagree on the ARN of {name!r}"
        )
        assert (item["createdTime"], item["lastUpdatedTime"]) == (
            got["createdTime"],
            got["lastUpdatedTime"],
        ), (
            f"listed timestamps {item['createdTime']!r}/{item['lastUpdatedTime']!r} differ from "
            f"Get's {got['createdTime']!r}/{got['lastUpdatedTime']!r}"
        )
        assert item["createdTime"] <= item["lastUpdatedTime"], (
            f"createdTime {item['createdTime']!r} is after lastUpdatedTime {item['lastUpdatedTime']!r}"
        )

    client.delete_api_key_credential_provider(name=first)
    seen = _poll_listing(ctx, client, present={second}, absent={first})
    assert seen[second]["credentialProviderArn"] == made[second]["credentialProviderArn"], (
        "the surviving provider's listed ARN changed after its sibling was deleted"
    )
    got = _error(lambda: client.get_api_key_credential_provider(name=first))
    assert got == ("ResourceNotFoundException", f"ApiKeyCredentialProvider not found for {first}"), (
        f"Get of the deleted provider answered {got!r}"
    )

    client.delete_api_key_credential_provider(name=second)
    _poll_listing(ctx, client, present=set(), absent={first, second})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
