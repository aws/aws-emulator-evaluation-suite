"""update-configuration-bundle-stale-parent-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-bundle-stale-parent-rejected"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]

_BUNDLE_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")

def _bundle_label(ctx) -> str:
    """A unique bundle name; bundle names admit only letters, digits and underscores."""
    return "".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2real-stale-"))[:60]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_bundle(client, bundle_id: str) -> None:
    """Delete the bundle and wait, bounded, until a read reports it gone."""
    try:
        client.delete_configuration_bundle(bundleId=bundle_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45
    while True:
        try:
            client.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("configuration bundle still readable 45s after its delete")
        time.sleep(2)


def _version_ids(client, bundle_id: str) -> set:
    pages = client.get_paginator("list_configuration_bundle_versions").paginate(bundleId=bundle_id)
    return {v["versionId"] for page in pages for v in page["versions"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An update whose first parent is no longer the latest version on its branch is refused with
    ConflictException and mints no version; the same update from the latest version succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-update.html
    """
    cb = ctx.client("bedrock-agentcore-control")
    name = _bundle_label(ctx)

    made = cb.create_configuration_bundle(
        bundleName=name,
        components={"summarizer": {"configuration": {"length": "short"}}},
        commitMessage="baseline",
        tags={"sim2real": CHECK},
    )
    bundle_id = made["bundleId"]
    v1 = made["versionId"]
    ctx.on_cleanup(lambda bid=bundle_id: _drop_bundle(cb, bid))
    assert _BUNDLE_ID.fullmatch(bundle_id), f"bundleId of {len(bundle_id)} chars does not match the id pattern"

    v2 = cb.update_configuration_bundle(
        bundleId=bundle_id,
        components={"summarizer": {"configuration": {"length": "medium"}}},
        parentVersionIds=[v1],
        commitMessage="medium summaries",
    )["versionId"]
    assert isinstance(v1, str) and v1 and isinstance(v2, str) and v2 and v1 != v2, (
        "the first update did not mint a non-empty version id distinct from the first version"
    )

    def _update_from(parent):
        return cb.update_configuration_bundle(
            bundleId=bundle_id,
            components={"summarizer": {"configuration": {"length": "long"}}},
            parentVersionIds=[parent],
            commitMessage="long summaries",
        )

    got = _refusal(lambda: _update_from(v1))
    stale_msg = f"First parent must be latest version on branch 'mainline'. Expected: {v2}, got: {v1}"
    assert got == ("ConflictException", stale_msg), (
        f"an update from the superseded version answered {got!r}, wanted ConflictException naming "
        f"the latest and the supplied parent"
    )

    latest = cb.get_configuration_bundle(bundleId=bundle_id)
    assert latest["versionId"] == v2, "the refused update moved the latest version"
    assert latest["components"]["summarizer"]["configuration"] == {"length": "medium"}, (
        f"after the refused update the latest components read {latest['components']!r}"
    )
    assert _version_ids(cb, bundle_id) == {v1, v2}, "the refused update added a version to the listing"

    v3 = _update_from(v2)["versionId"]
    assert v3 not in (v1, v2), "the accepted update did not mint a new version id"
    third = cb.get_configuration_bundle(bundleId=bundle_id)
    assert third["versionId"] == v3, "latest read does not point at the accepted update"
    assert third["lineageMetadata"]["parentVersionIds"] == [v2], (
        f"accepted update lineage parents read {third['lineageMetadata'].get('parentVersionIds')!r}"
    )
    assert third["components"]["summarizer"]["configuration"] == {"length": "long"}, (
        f"accepted update components read {third['components']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
