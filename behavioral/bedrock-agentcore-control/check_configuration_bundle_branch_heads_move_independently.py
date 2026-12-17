"""configuration-bundle-branch-heads-move-independently."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-bundle-branch-heads-move-independently"
GROUP = "branching"
SERVICES = ["bedrock-agentcore-control"]

_PART = "sim2realBranchedComponent"
_SIDE = "trial/prompt_tuning"
_BUNDLE_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")
_VERSION_ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _bundle_name(ctx) -> str:
    """Bundle names allow letters, digits and underscores only."""
    raw = ctx.unique_name("sim2realBranches")
    return "".join(ch for ch in raw if ch.isalnum() or ch == "_")[:60]


def _remove_bundle(control, bundle_id: str) -> None:
    """Delete the bundle and wait until a read answers not-found; other errors raise."""
    try:
        control.delete_configuration_bundle(bundleId=bundle_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120.0
    while True:
        try:
            control.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("bundle still readable 120 s after its delete")
        time.sleep(2.0)


def _commit(control, bundle_id: str, value: str, parents: list[str], branch: str | None = None):
    kwargs = {
        "bundleId": bundle_id,
        "components": {_PART: {"configuration": {"prompt": value}}},
        "parentVersionIds": parents,
        "commitMessage": f"set prompt {value}",
    }
    if branch:
        kwargs["branchName"] = branch
    version = control.update_configuration_bundle(**kwargs)["versionId"]
    assert _VERSION_ID.fullmatch(version), f"the commit of {value!r} returned versionId {version!r}"
    return version


def _head(control, bundle_id: str, branch: str) -> tuple[str, str, list[str], str]:
    """(versionId, prompt, parents, branch) of the latest version on ``branch``."""
    got = control.get_configuration_bundle(bundleId=bundle_id, branchName=branch)
    lineage = got["lineageMetadata"]
    return (
        got["versionId"],
        got["components"][_PART]["configuration"]["prompt"],
        lineage["parentVersionIds"],
        lineage["branchName"],
    )


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A commit on a new branch from an older version moves only that branch's head; a two-parent
    merge onto mainline then moves mainline alone, and each branch's latest read follows its own head.
    """
    control = ctx.client("bedrock-agentcore-control")

    created = control.create_configuration_bundle(
        bundleName=_bundle_name(ctx),
        components={_PART: {"configuration": {"prompt": "base"}}},
        commitMessage="set prompt base",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(lambda bid=bundle_id: _remove_bundle(control, bid))
    assert _BUNDLE_ID.fullmatch(bundle_id), f"bundleId of {len(bundle_id)} chars breaks its pattern"
    base = created["versionId"]
    assert _VERSION_ID.fullmatch(base), f"the created versionId {base!r} is not a lowercase UUID"

    main_two = _commit(control, bundle_id, "main-two", [base])
    side_one = _commit(control, bundle_id, "side-one", [base], branch=_SIDE)

    got = _head(control, bundle_id, "mainline")
    assert got == (main_two, "main-two", [base], "mainline"), (
        f"mainline head after a commit on another branch reads {got[1:]!r}; "
        f"head is the second mainline version: {got[0] == main_two}"
    )
    got = _head(control, bundle_id, _SIDE)
    assert got == (side_one, "side-one", [base], _SIDE), (
        f"the side branch head reads {got[1:]!r}; head is its first commit: {got[0] == side_one}"
    )

    merged = _commit(control, bundle_id, "merged", [main_two, side_one])
    assert merged not in (base, main_two, side_one), "the merge reused an existing version id"

    got = _head(control, bundle_id, "mainline")
    assert got == (merged, "merged", [main_two, side_one], "mainline"), (
        f"mainline head after the merge reads {got[1:]!r}; head is the merge: {got[0] == merged}"
    )
    got = _head(control, bundle_id, _SIDE)
    assert got == (side_one, "side-one", [base], _SIDE), (
        f"the merge moved the side branch: it reads {got[1:]!r}; head unchanged: {got[0] == side_one}"
    )

    pinned = control.get_configuration_bundle_version(bundleId=bundle_id, versionId=main_two)
    prompt = pinned["components"][_PART]["configuration"]["prompt"]
    assert prompt == "main-two", f"the superseded mainline version now holds prompt {prompt!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
