"""api-key-credential-provider-list-item-matches-get-after-update."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-credential-provider-list-item-matches-get-after-update"
GROUP = "consistency"
SERVICES = ["bedrock-agentcore-control"]

_SHARED = ("name", "credentialProviderArn", "createdTime", "lastUpdatedTime")


def _budget(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    if left is None:
        return ceiling
    return max(15.0, min(ceiling, left - 45.0))


def _find(bac, name: str):
    """The listing's item for ``name``, walking every page, or None when no page holds it."""
    kwargs = {"maxResults": 100}
    while True:
        page = bac.list_api_key_credential_providers(**kwargs)
        for item in page["credentialProviders"]:
            if item["name"] == name:
                return item
        if not page.get("nextToken"):
            return None
        kwargs["nextToken"] = page["nextToken"]


def _agreeing_item(ctx, bac, name: str, want: dict) -> None:
    """Poll the listing until its item for ``name`` carries ``want``'s shared members; raise if it never does."""
    stop = time.monotonic() + _budget(ctx, 120.0)
    while True:
        item = _find(bac, name)
        if item is not None and all(item.get(k) == want[k] for k in _SHARED):
            return
        if time.monotonic() > stop:
            shown = None if item is None else {k: item.get(k) for k in _SHARED}
            raise AssertionError(
                f"the listing never agreed with GetApiKeyCredentialProvider: listed {shown!r}, "
                f"read createdTime={want['createdTime']!r} lastUpdatedTime={want['lastUpdatedTime']!r}"
            )
        time.sleep(2)


def _drop(bac, name: str) -> None:
    try:
        bac.delete_api_key_credential_provider(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A provider's ListApiKeyCredentialProviders item converges to its Get on name, ARN, createdTime and
    lastUpdatedTime, and converges again after an update that replaced only the key, which keeps both.
    """
    bac = ctx.client("bedrock-agentcore-control")
    name = ctx.unique_name("sim2real-akcp-agree-")[:128]

    made = bac.create_api_key_credential_provider(
        name=name, apiKey="placeholder-key-one-0000", tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(lambda n=name: _drop(bac, n))
    assert made["name"] == name, f"CreateApiKeyCredentialProvider named {made['name']!r}, sent {name!r}"

    arn_form = (
        rf"arn:aws[a-z-]*:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:"
        rf"token-vault/[^/]+/apikeycredentialprovider/{re.escape(name)}"
    )
    assert re.fullmatch(arn_form, made["credentialProviderArn"]), (
        f"CreateApiKeyCredentialProvider returned ARN {made['credentialProviderArn']!r}, "
        "expected a token-vault apikeycredentialprovider ARN in this account and Region ending in the name"
    )

    before = bac.get_api_key_credential_provider(name=name)
    assert before["credentialProviderArn"] == made["credentialProviderArn"], (
        "GetApiKeyCredentialProvider returned a different ARN from the one the create returned"
    )
    assert isinstance(before["createdTime"], datetime.datetime), f"createdTime is {before['createdTime']!r}"
    assert isinstance(before["lastUpdatedTime"], datetime.datetime), (
        f"lastUpdatedTime is {before['lastUpdatedTime']!r}"
    )
    assert before["lastUpdatedTime"] >= before["createdTime"], (
        f"lastUpdatedTime {before['lastUpdatedTime']!r} precedes createdTime {before['createdTime']!r}"
    )
    _agreeing_item(ctx, bac, name, before)

    updated = bac.update_api_key_credential_provider(name=name, apiKey="placeholder-key-two-0000")
    assert updated["credentialProviderArn"] == before["credentialProviderArn"], (
        "UpdateApiKeyCredentialProvider returned a different ARN from the provider it updated"
    )
    after = bac.get_api_key_credential_provider(name=name)
    # Replacing only the key rewrites the stored secret; the provider record keeps both timestamps.
    assert (after["createdTime"], after["lastUpdatedTime"]) == (before["createdTime"], before["lastUpdatedTime"]), (
        f"a key-only update moved the timestamps from {before['createdTime']!r}/{before['lastUpdatedTime']!r} "
        f"to {after['createdTime']!r}/{after['lastUpdatedTime']!r}"
    )
    assert (updated["createdTime"], updated["lastUpdatedTime"]) == (after["createdTime"], after["lastUpdatedTime"]), (
        f"the update returned {updated['createdTime']!r}/{updated['lastUpdatedTime']!r}, "
        f"a read {after['createdTime']!r}/{after['lastUpdatedTime']!r}"
    )
    _agreeing_item(ctx, bac, name, after)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
