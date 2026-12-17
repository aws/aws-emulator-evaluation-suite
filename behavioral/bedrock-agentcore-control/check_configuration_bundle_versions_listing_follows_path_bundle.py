"""configuration-bundle-versions-listing-follows-path-bundle."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-bundle-versions-listing-follows-path-bundle"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]


def _remove_bundle(cp, bundle_id: str) -> None:
    """Delete one bundle; only its not-found answer means there is nothing left to delete."""
    try:
        cp.delete_configuration_bundle(bundleId=bundle_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _versions(cp, bundle_id: str) -> list[dict]:
    rows: list[dict] = []
    token = None
    while True:
        extra = {"nextToken": token} if token else {}
        page = cp.list_configuration_bundle_versions(bundleId=bundle_id, **extra)
        rows += page["versions"]
        token = page.get("nextToken")
        if not token:
            return rows


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListConfigurationBundleVersions returns exactly the versions of the bundle named in its path,
    each row naming that bundle, and an update's version records its parent in lineage metadata.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListConfigurationBundleVersions.html
    """
    cp = ctx.client("bedrock-agentcore-control")

    def create(note: str) -> dict:
        made = cp.create_configuration_bundle(
            bundleName=ctx.unique_name("sim2real"),
            components={"summarizer": {"configuration": {"note": note}}},
            commitMessage=f"{note} base",
            tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(lambda bid=made["bundleId"]: _remove_bundle(cp, bid))
        return made

    tall, short = create("tall"), create("short")
    tall_id, short_id = tall["bundleId"], short["bundleId"]

    tall_child = cp.update_configuration_bundle(
        bundleId=tall_id,
        components={"summarizer": {"configuration": {"note": "tall child"}}},
        parentVersionIds=[tall["versionId"]],
        commitMessage="tall child",
    )["versionId"]
    tall_grandchild = cp.update_configuration_bundle(
        bundleId=tall_id,
        components={"summarizer": {"configuration": {"note": "tall grandchild"}}},
        parentVersionIds=[tall_child],
        commitMessage="tall grandchild",
    )["versionId"]

    want_tall = {tall["versionId"], tall_child, tall_grandchild}
    deadline = time.monotonic() + 60
    while True:
        tall_rows = _versions(cp, tall_id)
        tall_ids = {r["versionId"] for r in tall_rows}
        if tall_ids >= want_tall or time.monotonic() > deadline:
            break
        time.sleep(2)
    short_rows = _versions(cp, short_id)
    assert tall_ids == want_tall, (
        f"the three-version bundle lists {len(tall_ids)} version(s), "
        f"{len(tall_ids & want_tall)} of its own three"
    )
    assert len(tall_rows) == 3, f"the three-version bundle listed {len(tall_rows)} rows"
    assert {r["versionId"] for r in short_rows} == {short["versionId"]}, (
        f"the one-version bundle lists {len(short_rows)} row(s) instead of only its own version"
    )
    mislabeled = [r for r in tall_rows if r["bundleId"] != tall_id] + [
        r for r in short_rows if r["bundleId"] != short_id
    ]
    assert not mislabeled, f"{len(mislabeled)} listed version(s) name the other bundle than the path's"

    grand = cp.get_configuration_bundle_version(bundleId=tall_id, versionId=tall_grandchild)
    parents = grand["lineageMetadata"]["parentVersionIds"]
    assert parents == [tall_child], (
        f"the grandchild records {len(parents)} parent(s); its own parent present: {tall_child in parents}"
    )
    assert grand["components"]["summarizer"]["configuration"]["note"] == "tall grandchild", (
        "the grandchild version did not read back its own components"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
