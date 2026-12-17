"""configuration-bundle-branch-filter-lists-only-that-branch."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-bundle-branch-filter-lists-only-that-branch"
GROUP = "query"
SERVICES = ["bedrock-agentcore-control"]

_BUNDLE_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")
_VERSION_ID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
_TRUNK = "trunk"
_SIDE = "feature/side"


def _drop_bundle(control, bundle_id):
    def go():
        try:
            control.delete_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _listing(control, bundle_id, **version_filter):
    """Every version summary ListConfigurationBundleVersions returns, across all pages."""
    found, token = [], None
    for _ in range(20):
        params = {"bundleId": bundle_id, "maxResults": 2}
        if version_filter:
            params["filter"] = version_filter
        if token:
            params["nextToken"] = token
        page = control.list_configuration_bundle_versions(**params)
        found.extend(page["versions"])
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListConfigurationBundleVersions did not finish within 20 pages")


def _branch_of(summary):
    return (summary.get("lineageMetadata") or {}).get("branchName")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A branchName filter on ListConfigurationBundleVersions returns exactly the versions committed
    to that branch, an unused branch lists nothing, and latestPerBranch alone keeps each branch's
    newest commit.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-list.html
    """
    control = ctx.client("bedrock-agentcore-control")
    name = "".join(c for c in ctx.unique_name("sim2real_branches_") if c.isalnum() or c == "_")[:60]

    first = control.create_configuration_bundle(
        bundleName=name, branchName=_TRUNK, commitMessage="base settings",
        components={"router": {"configuration": {"mode": "base"}}},
        tags={"sim2real": CHECK},
    )
    bundle_id, base = first["bundleId"], first["versionId"]
    ctx.on_cleanup(_drop_bundle(control, bundle_id))
    assert _BUNDLE_ID.match(bundle_id), (
        f"CreateConfigurationBundle returned a {len(bundle_id)}-character bundleId outside the bundle id pattern"
    )
    assert _VERSION_ID.match(base), "CreateConfigurationBundle returned a versionId that is not a lowercase UUID"

    side = control.update_configuration_bundle(
        bundleId=bundle_id, parentVersionIds=[base], branchName=_SIDE,
        commitMessage="side experiment",
        components={"router": {"configuration": {"mode": "side"}}},
    )["versionId"]
    assert _VERSION_ID.match(side), "UpdateConfigurationBundle on the side branch returned a non-UUID versionId"
    tip = control.update_configuration_bundle(
        bundleId=bundle_id, parentVersionIds=[base], branchName=_TRUNK,
        commitMessage="trunk follow-up",
        components={"router": {"configuration": {"mode": "trunk-2"}}},
    )["versionId"]
    assert _VERSION_ID.match(tip), "UpdateConfigurationBundle on the trunk returned a non-UUID versionId"
    assert len({base, side, tip}) == 3, "the three commits did not mint three distinct version ids"

    deadline = time.monotonic() + 60
    while True:
        everything = {v["versionId"]: _branch_of(v) for v in _listing(control, bundle_id)}
        if len(everything) >= 3 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert everything == {base: _TRUNK, side: _SIDE, tip: _TRUNK}, (
        f"the unfiltered listing maps versions to branches as {sorted(everything.values())!r}, "
        f"expected two on {_TRUNK!r} and one on {_SIDE!r}"
    )

    on_side = _listing(control, bundle_id, branchName=_SIDE)
    assert [v["versionId"] for v in on_side] == [side], (
        f"filtering on {_SIDE!r} returned {len(on_side)} version(s) on branches "
        f"{[_branch_of(v) for v in on_side]!r}, expected only the side commit"
    )

    on_trunk = _listing(control, bundle_id, branchName=_TRUNK)
    trunk_ids = sorted(v["versionId"] for v in on_trunk)
    assert trunk_ids == sorted([base, tip]), (
        f"filtering on {_TRUNK!r} returned {len(on_trunk)} version(s); the side commit is "
        f"{'included' if side in trunk_ids else 'absent'}, expected exactly the base and trunk tip"
    )
    assert {_branch_of(v) for v in on_trunk} == {_TRUNK}, (
        f"a {_TRUNK!r} filter returned summaries on branches {[_branch_of(v) for v in on_trunk]!r}"
    )

    unused = _listing(control, bundle_id, branchName="never_committed")
    assert unused == [], f"a branch with no commits listed {len(unused)} version(s)"

    newest = sorted((_branch_of(v), v["versionId"])
                    for v in _listing(control, bundle_id, latestPerBranch=True))
    assert newest == sorted([(_TRUNK, tip), (_SIDE, side)]), (
        f"latestPerBranch returned branches {[b for b, _ in newest]!r} with the trunk tip "
        f"{'kept' if (_TRUNK, tip) in newest else 'missing'}, expected one newest version per branch"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
