"""list-bundle-versions-latest-per-branch-returns-branch-heads."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-bundle-versions-latest-per-branch-returns-branch-heads"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]

_FEATURE = "sim2real-feature"
_BUNDLE_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")
_VERSION_ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With two versions on the default branch and two on a forked branch, latestPerBranch lists only
    the newest version of each branch, a child inherits its parent's branch, and a branch filter
    lists that branch's versions alone.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_VersionFilter.html
    """
    control = ctx.client("bedrock-agentcore-control")
    bundle_name = "".join(ch for ch in ctx.unique_name("sim2realBranchHeads") if ch.isalnum())

    created = control.create_configuration_bundle(
        bundleName=bundle_name,
        components={"headsComponent": {"configuration": {"step": 1}}},
        commitMessage="first default-branch version",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    root = created["versionId"]
    ctx.on_cleanup(_teardown(lambda: control.delete_configuration_bundle(bundleId=bundle_id),
                             "ResourceNotFoundException"))
    assert _BUNDLE_ID.fullmatch(bundle_id), f"bundleId of {len(bundle_id)} chars breaks its pattern"
    assert _VERSION_ID.fullmatch(root), f"first versionId {root!r} is not a lowercase UUID"

    main_head = _commit(control, bundle_id, [root], 2, None)
    feature_first = _commit(control, bundle_id, [root], 3, _FEATURE)
    feature_head = _commit(control, bundle_id, [feature_first], 4, None)

    # The default branch holds the first version and its child committed without branchName.
    default_branch = _branch_of(control, bundle_id, root)
    main_branch = _branch_of(control, bundle_id, main_head)
    assert main_branch == default_branch, (
        f"child of the first version reports branch {main_branch!r}, expected {default_branch!r}"
    )
    assert default_branch != _FEATURE, f"first version already sits on {_FEATURE!r}"

    every = {root, main_head, feature_first, feature_head}
    assert len(every) == 4, f"expected four distinct version ids, got {sorted(every)!r}"
    listed = _poll_versions(control, bundle_id, None, every)
    assert listed == every, f"unfiltered listing returned {sorted(listed)!r}"

    # A version committed without branchName inherits its parent's branch.
    head_meta = control.get_configuration_bundle_version(bundleId=bundle_id, versionId=feature_head)
    head_branch = head_meta["lineageMetadata"]["branchName"]
    assert head_branch == _FEATURE, (
        f"child of a {_FEATURE!r} version reports branch {head_branch!r}, expected it inherited"
    )
    head_parents = head_meta["lineageMetadata"]["parentVersionIds"]
    assert head_parents == [feature_first], (
        f"feature head lists parents {head_parents!r}, expected exactly its one parent"
    )

    heads = _poll_versions(control, bundle_id, {"latestPerBranch": True}, {main_head, feature_head})
    assert heads == {main_head, feature_head}, (
        f"latestPerBranch returned {sorted(heads)!r}, expected one head per branch"
    )

    on_feature = _poll_versions(
        control, bundle_id, {"branchName": _FEATURE}, {feature_first, feature_head}
    )
    assert on_feature == {feature_first, feature_head}, (
        f"branch filter {_FEATURE!r} returned {sorted(on_feature)!r}, expected its two versions"
    )

    on_default = _poll_versions(
        control, bundle_id, {"branchName": default_branch}, {root, main_head}
    )
    assert on_default == {root, main_head}, (
        f"branch filter {default_branch!r} returned {sorted(on_default)!r}, expected its two versions"
    )


def _commit(control, bundle_id, parents, step, branch):
    kwargs = {
        "bundleId": bundle_id,
        "components": {"headsComponent": {"configuration": {"step": step}}},
        "commitMessage": f"version {step}",
        "parentVersionIds": parents,
    }
    if branch is not None:
        kwargs["branchName"] = branch
    version_id = control.update_configuration_bundle(**kwargs)["versionId"]
    assert _VERSION_ID.fullmatch(version_id), f"versionId {version_id!r} is not a lowercase UUID"
    return version_id


def _branch_of(control, bundle_id, version_id):
    meta = control.get_configuration_bundle_version(bundleId=bundle_id, versionId=version_id)
    return meta["lineageMetadata"]["branchName"]


def _list_versions(control, bundle_id, version_filter):
    kwargs = {"bundleId": bundle_id, "maxResults": 100}
    if version_filter is not None:
        kwargs["filter"] = version_filter
    found = set()
    while True:
        page = control.list_configuration_bundle_versions(**kwargs)
        found.update(v["versionId"] for v in page["versions"])
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


def _poll_versions(control, bundle_id, version_filter, want, timeout_s=60.0):
    """Read the version ids until they equal ``want``; raise with the last read on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        got = _list_versions(control, bundle_id, version_filter)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"versions for filter {version_filter!r} stayed {sorted(got)!r}, "
                                 f"expected {sorted(want)!r}")
        time.sleep(2)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
