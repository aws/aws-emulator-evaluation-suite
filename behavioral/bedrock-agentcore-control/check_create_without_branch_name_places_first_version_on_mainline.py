"""create-without-branch-name-places-first-version-on-mainline."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-without-branch-name-places-first-version-on-mainline"
GROUP = "defaults"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "toolSettings"
_NAMED_BRANCH = "staging"


def _gone_ok(undo):
    """Cleanup wrapper: a bundle that is already gone is fine, any other failure raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise

    return run_undo


def _listed(client, bundle_id, version_filter, want, *, budget_s=60.0):
    """Poll the single-page filtered version listing until its ids equal ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        page = client.list_configuration_bundle_versions(
            bundleId=bundle_id, filter=version_filter, maxResults=100
        )
        ids = sorted(v["versionId"] for v in page["versions"])
        if ids == sorted(want) and not page.get("nextToken"):
            return page["versions"]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"filter {version_filter!r} listed {ids!r}, expected exactly {sorted(want)!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bundle created with no branchName records its first version on branch mainline, where a
    mainline read and filter find it; a bundle created on a named branch has nothing on mainline.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-create.html
    """
    client = ctx.client("bedrock-agentcore-control")

    plain = client.create_configuration_bundle(
        bundleName=ctx.unique_name("bundle_dflt_"),
        components={_COMPONENT: {"configuration": {"retries": 2}}},
    )
    plain_id = plain["bundleId"]
    ctx.on_cleanup(_gone_ok(lambda bid=plain_id: client.delete_configuration_bundle(bundleId=bid)))

    named = client.create_configuration_bundle(
        bundleName=ctx.unique_name("bundle_named_"),
        branchName=_NAMED_BRANCH,
        components={_COMPONENT: {"configuration": {"retries": 5}}},
    )
    named_id = named["bundleId"]
    ctx.on_cleanup(_gone_ok(lambda bid=named_id: client.delete_configuration_bundle(bundleId=bid)))

    version = client.get_configuration_bundle_version(
        bundleId=plain_id, versionId=plain["versionId"]
    )
    lineage = version["lineageMetadata"]
    assert lineage["branchName"] == "mainline", (
        f"expected the first version of a bundle created without branchName on 'mainline', "
        f"got {lineage.get('branchName')!r}"
    )
    assert lineage.get("parentVersionIds", []) == [], (
        f"expected the first version to have no parent, got {lineage.get('parentVersionIds')!r}"
    )

    on_main = client.get_configuration_bundle(bundleId=plain_id, branchName="mainline")
    assert on_main["versionId"] == plain["versionId"], (
        "expected the mainline read to resolve to the first version, got a different version id"
    )
    retries = on_main["components"][_COMPONENT]["configuration"]["retries"]
    assert retries == 2, f"expected the mainline read to carry retries 2, got {retries!r}"

    _listed(client, plain_id, {"branchName": "mainline"}, [plain["versionId"]])

    named_version = client.get_configuration_bundle_version(
        bundleId=named_id, versionId=named["versionId"]
    )
    named_branch = named_version["lineageMetadata"]["branchName"]
    assert named_branch == _NAMED_BRANCH, (
        f"expected an explicit branchName to be kept as {_NAMED_BRANCH!r}, got {named_branch!r}"
    )
    _listed(client, named_id, {"branchName": _NAMED_BRANCH}, [named["versionId"]])
    _listed(client, named_id, {"branchName": "mainline"}, [])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
