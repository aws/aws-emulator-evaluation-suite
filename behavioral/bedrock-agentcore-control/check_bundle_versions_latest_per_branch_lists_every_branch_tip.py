"""bundle-versions-latest-per-branch-lists-every-branch-tip."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bundle-versions-latest-per-branch-lists-every-branch-tip"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]

_PART = "routingRules"
_FEATURE = "feature_routing"


def _bundle_name(ctx) -> str:
    """A unique bundle name in the letters, digits and underscores the name pattern allows."""
    raw = ctx.unique_name("sim2real-lpb-")
    return "".join(c if c.isalnum() else "_" for c in raw)[:60]


def _components(level: int) -> dict:
    return {_PART: {"configuration": {"level": level}}}


def _version_ids(control, bundle_id: str, version_filter: dict) -> list:
    """Every version id the filter lists, across all pages, in the order returned."""
    ids, token = [], None
    while True:
        kwargs = {"bundleId": bundle_id, "filter": version_filter, "maxResults": 20}
        if token:
            kwargs["nextToken"] = token
        page = control.list_configuration_bundle_versions(**kwargs)
        ids.extend(v["versionId"] for v in page["versions"])
        token = page.get("nextToken")
        if not token:
            return ids


def _listed(control, bundle_id: str, version_filter: dict, expected: set) -> list:
    """List with the filter until the listed set equals ``expected``; raise on the last listing."""
    deadline = time.monotonic() + 60.0
    while True:
        ids = _version_ids(control, bundle_id, version_filter)
        if set(ids) == expected:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(
                f"filter {version_filter!r} listed {sorted(ids)!r}, expected {sorted(expected)!r}"
            )
        time.sleep(1.0)


def _delete_bundle(control, bundle_id: str) -> None:
    """Delete the bundle and read until it answers not-found."""
    try:
        control.delete_configuration_bundle(bundleId=bundle_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 60.0
    while True:
        try:
            control.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"bundle {bundle_id!r} still readable 60s after its delete")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """latestPerBranch lists exactly one newest version per branch, whether or not branchName is
    also given, while branchName alone lists every version on that one branch.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-list.html
    """
    control = ctx.client("bedrock-agentcore-control")

    created = control.create_configuration_bundle(
        bundleName=_bundle_name(ctx),
        components=_components(1),
        commitMessage="level one",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(lambda bid=bundle_id: _delete_bundle(control, bid))
    main_1 = created["versionId"]

    main_2 = control.update_configuration_bundle(
        bundleId=bundle_id, components=_components(2), parentVersionIds=[main_1],
        commitMessage="level two",
    )["versionId"]
    feature_1 = control.update_configuration_bundle(
        bundleId=bundle_id, components=_components(10), parentVersionIds=[main_1],
        branchName=_FEATURE, commitMessage="feature start",
    )["versionId"]
    feature_2 = control.update_configuration_bundle(
        bundleId=bundle_id, components=_components(11), parentVersionIds=[feature_1],
        branchName=_FEATURE, commitMessage="feature follow-up",
    )["versionId"]

    every = _listed(control, bundle_id, {}, {main_1, main_2, feature_1, feature_2})
    assert len(every) == 4, f"the unfiltered listing repeated a version: {every!r}"

    tips = {main_2, feature_2}
    alone = _listed(control, bundle_id, {"latestPerBranch": True}, tips)
    assert len(alone) == 2, f"latestPerBranch alone repeated a tip: {alone!r}"
    for branch in (_FEATURE, "mainline"):
        both = _listed(control, bundle_id, {"latestPerBranch": True, "branchName": branch}, tips)
        assert len(both) == 2, (
            f"latestPerBranch with branchName={branch!r} listed {both!r}, expected the two tips once"
        )

    feature_only = _listed(control, bundle_id, {"branchName": _FEATURE}, {feature_1, feature_2})
    assert len(feature_only) == 2, f"branchName alone repeated a version: {feature_only!r}"
    main_only = _listed(control, bundle_id, {"branchName": "mainline"}, {main_1, main_2})
    assert len(main_only) == 2, f"branchName=mainline repeated a version: {main_only!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
