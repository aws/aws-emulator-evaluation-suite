"""configuration-bundle-version-read-mirrors-latest-read-plus-version-created-at."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-bundle-version-read-mirrors-latest-read-plus-version-created-at"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]

_BUNDLE_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")


def _bundle_label(ctx) -> str:
    """A unique bundle name; bundle names admit only letters, digits and underscores."""
    return "".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2real-vread-"))[:60]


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


def _fields(resp: dict) -> dict:
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _listed_versions(client, bundle_id: str) -> dict:
    pages = client.get_paginator("list_configuration_bundle_versions").paginate(bundleId=bundle_id)
    return {v["versionId"]: v for page in pages for v in page["versions"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetConfigurationBundleVersion of the latest version returns every GetConfigurationBundle field
    with the same value except updatedAt, plus versionCreatedAt, which matches the version listing.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-get.html
    """
    cb = ctx.client("bedrock-agentcore-control")
    name = _bundle_label(ctx)

    made = cb.create_configuration_bundle(
        bundleName=name,
        description="pricing knobs for the quoting agent",
        components={"quoteEngine": {"configuration": {"currency": "EUR", "margin": 0.15}}},
        commitMessage="seed pricing",
        tags={"sim2real": CHECK},
    )
    bundle_id = made["bundleId"]
    v1 = made["versionId"]
    ctx.on_cleanup(lambda bid=bundle_id: _drop_bundle(cb, bid))
    assert _BUNDLE_ID.fullmatch(bundle_id), f"bundleId of {len(bundle_id)} chars does not match the id pattern"
    assert isinstance(v1, str) and v1, f"create returned versionId {v1!r}, wanted a non-empty string"

    v2 = cb.update_configuration_bundle(
        bundleId=bundle_id,
        components={"quoteEngine": {"configuration": {"currency": "EUR", "margin": 0.2}}},
        parentVersionIds=[v1],
        commitMessage="raise margin",
    )["versionId"]
    assert isinstance(v2, str) and v2 and v2 != v1, (
        f"update returned versionId {v2!r}, wanted a non-empty string distinct from the first version"
    )

    latest = _fields(cb.get_configuration_bundle(bundleId=bundle_id))
    assert latest["versionId"] == v2, f"latest read points at a version other than the update's ({latest['versionId']!r})"
    pinned = _fields(cb.get_configuration_bundle_version(bundleId=bundle_id, versionId=v2))

    expected_keys = (set(latest) - {"updatedAt"}) | {"versionCreatedAt"}
    assert set(pinned) == expected_keys, (
        f"version read fields {sorted(pinned)} differ from latest read fields {sorted(latest)} "
        f"minus updatedAt plus versionCreatedAt"
    )
    for key in sorted(set(latest) & set(pinned)):
        assert pinned[key] == latest[key], (
            f"field {key!r} differs between the version read ({pinned[key]!r}) and the latest read ({latest[key]!r})"
        )
    assert pinned["lineageMetadata"]["parentVersionIds"] == [v1], (
        f"second version lineage parents read {pinned['lineageMetadata'].get('parentVersionIds')!r}"
    )

    first = _fields(cb.get_configuration_bundle_version(bundleId=bundle_id, versionId=v1))
    assert first["components"]["quoteEngine"]["configuration"]["margin"] == 0.15, (
        f"first version components read {first['components']!r}"
    )
    assert first["createdAt"] == pinned["createdAt"], "createdAt differs between versions of one bundle"
    assert first["versionCreatedAt"] <= pinned["versionCreatedAt"], (
        f"first version created at {first['versionCreatedAt']!r}, after the second at {pinned['versionCreatedAt']!r}"
    )

    listed = _listed_versions(cb, bundle_id)
    assert set(listed) == {v1, v2}, f"version listing holds {len(listed)} ids, wanted exactly the two versions made"
    for vid, read in ((v1, first), (v2, pinned)):
        assert listed[vid]["versionCreatedAt"] == read["versionCreatedAt"], (
            f"listing versionCreatedAt {listed[vid]['versionCreatedAt']!r} differs from the version read "
            f"{read['versionCreatedAt']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
