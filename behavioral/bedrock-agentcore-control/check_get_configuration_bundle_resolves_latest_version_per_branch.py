"""get-configuration-bundle-resolves-latest-version-per-branch."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-configuration-bundle-resolves-latest-version-per-branch"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "routingSettings"
_SIDE_BRANCH = "experiment/alpha"


def _bundle_name(ctx) -> str:
    """A unique bundle name in the bundle grammar, which admits letters, digits and underscores."""
    return ctx.unique_name("sim2real_branchread_").replace("-", "_")[:90]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stage(doc) -> str:
    return doc["components"][_COMPONENT]["configuration"]["stage"]


def _branch_versions(control, bundle_id, branch):
    pages = control.get_paginator("list_configuration_bundle_versions").paginate(
        bundleId=bundle_id, filter={"branchName": branch}
    )
    return {v["versionId"] for page in pages for v in page["versions"]}


def _branch_versions_holding(ctx, control, bundle_id, branch, wanted: set) -> set:
    """Version ids filtered to ``branch`` once all of ``wanted`` show; the filtered listing can lag."""
    left = ctx.time_left()
    budget_s = 60.0 if left is None else max(5.0, min(60.0, left - 15.0))
    deadline = time.monotonic() + budget_s
    while True:
        found = _branch_versions(control, bundle_id, branch)
        if wanted <= found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(wanted - found)} written version(s) were still missing from the "
                f"{branch!r} listing after {budget_s:.0f}s"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetConfigurationBundle with branchName returns the newest version on that branch, mainline
    included, and a read without branchName returns a branch tip, never an older version.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-get.html
    """
    control = ctx.client("bedrock-agentcore-control")

    created = control.create_configuration_bundle(
        bundleName=_bundle_name(ctx),
        components={_COMPONENT: {"configuration": {"stage": "root"}}},
        commitMessage="root version",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(
        _teardown(
            lambda: control.delete_configuration_bundle(bundleId=bundle_id),
            "ResourceNotFoundException",
        )
    )
    root = created["versionId"]

    side_open = control.update_configuration_bundle(
        bundleId=bundle_id,
        components={_COMPONENT: {"configuration": {"stage": "side"}}},
        parentVersionIds=[root],
        branchName=_SIDE_BRANCH,
        commitMessage="open the side branch",
    )["versionId"]

    # No branchName: the new version inherits its parent's branch, mainline.
    main_tip = control.update_configuration_bundle(
        bundleId=bundle_id,
        components={_COMPONENT: {"configuration": {"stage": "main-next"}}},
        parentVersionIds=[root],
        commitMessage="advance mainline",
    )["versionId"]

    side = control.update_configuration_bundle(
        bundleId=bundle_id,
        components={_COMPONENT: {"configuration": {"stage": "side-next"}}},
        parentVersionIds=[side_open],
        branchName=_SIDE_BRANCH,
        commitMessage="advance the side branch",
    )["versionId"]
    assert len({root, side_open, side, main_tip}) == 4, (
        f"expected four distinct version ids, got root={root!r} side={side_open!r},{side!r} "
        f"main={main_tip!r}"
    )

    named_main = control.get_configuration_bundle(bundleId=bundle_id, branchName="mainline")
    assert named_main["versionId"] == main_tip, (
        f"branchName='mainline' returned {named_main['versionId']!r}, expected the mainline tip "
        f"{main_tip!r} (side branch tip is {side!r})"
    )
    assert _stage(named_main) == "main-next", (
        f"branchName='mainline' returned stage {_stage(named_main)!r}, expected 'main-next'"
    )
    assert named_main["lineageMetadata"]["branchName"] == "mainline", (
        f"the mainline read's branch is {named_main['lineageMetadata'].get('branchName')!r}, "
        "expected 'mainline'"
    )

    # The documentation names the mainline tip, while AWS can answer with the other branch's tip,
    # so only what holds either way is asserted: the read returns one of the two tips.
    default_read = control.get_configuration_bundle(bundleId=bundle_id)
    assert default_read["versionId"] in {main_tip, side}, (
        f"a read without branchName returned version {default_read['versionId']!r}, expected the "
        f"mainline tip {main_tip!r} or the side branch tip {side!r}"
    )

    side_read = control.get_configuration_bundle(bundleId=bundle_id, branchName=_SIDE_BRANCH)
    assert side_read["versionId"] == side, (
        f"branchName={_SIDE_BRANCH!r} returned version {side_read['versionId']!r}, "
        f"expected that branch's newest version {side!r}"
    )
    assert _stage(side_read) == "side-next", (
        f"branchName={_SIDE_BRANCH!r} returned stage {_stage(side_read)!r}, expected 'side-next'"
    )
    lineage = side_read["lineageMetadata"]
    assert lineage["branchName"] == _SIDE_BRANCH, (
        f"the side read's lineage names branch {lineage.get('branchName')!r}, "
        f"expected {_SIDE_BRANCH!r}"
    )
    assert lineage["parentVersionIds"] == [side_open], (
        f"the side tip's parents are {lineage.get('parentVersionIds')!r}, expected [{side_open!r}]"
    )

    side_listed = _branch_versions_holding(ctx, control, bundle_id, _SIDE_BRANCH, {side_open, side})
    assert side_listed == {side_open, side}, (
        f"versions filtered to {_SIDE_BRANCH!r} were {sorted(side_listed)!r}, "
        f"expected {sorted({side_open, side})!r}"
    )
    main_listed = _branch_versions_holding(ctx, control, bundle_id, "mainline", {root, main_tip})
    assert main_listed == {root, main_tip}, (
        f"versions filtered to 'mainline' were {sorted(main_listed)!r}, "
        f"expected {sorted({root, main_tip})!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
