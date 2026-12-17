"""bundle-branchless-read-returns-newest-version-on-any-branch."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bundle-branchless-read-returns-newest-version-on-any-branch"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]

_PART = "agentPrompt"
_SIDE_BRANCH = "trial/short_answers"


def _bundle_name(ctx) -> str:
    """A unique bundle name in the letters, digits and underscores the name pattern allows."""
    raw = ctx.unique_name("sim2real-tip-")
    return "".join(c if c.isalnum() else "_" for c in raw)[:60]


def _components(text: str) -> dict:
    return {_PART: {"configuration": {"prompt": text}}}


def _prompt(answer: dict) -> str:
    return answer["components"][_PART]["configuration"]["prompt"]


def _read_until(control, bundle_id: str, want: str, branch: str | None = None) -> dict:
    """GetConfigurationBundle until it answers version ``want``; raise naming the last answer."""
    kwargs = {"bundleId": bundle_id}
    if branch:
        kwargs["branchName"] = branch
    deadline = time.monotonic() + 60.0
    while True:
        answer = control.get_configuration_bundle(**kwargs)
        if answer["versionId"] == want:
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(
                f"a read with branch {branch!r} answered version {answer['versionId']!r} "
                f"(branch {answer['lineageMetadata'].get('branchName')!r}), expected {want!r}"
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
    """A GetConfigurationBundle naming no branch returns the most recently written version on any
    branch, while naming a branch returns that branch's newest version.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-update.html
    """
    control = ctx.client("bedrock-agentcore-control")

    created = control.create_configuration_bundle(
        bundleName=_bundle_name(ctx),
        components=_components("first mainline prompt"),
        commitMessage="initial prompt",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(lambda bid=bundle_id: _delete_bundle(control, bid))
    root = created["versionId"]

    tip = control.update_configuration_bundle(
        bundleId=bundle_id,
        components=_components("second mainline prompt"),
        parentVersionIds=[root],
        commitMessage="refine prompt on mainline",
    )["versionId"]
    side = control.update_configuration_bundle(
        bundleId=bundle_id,
        components=_components("side branch prompt"),
        parentVersionIds=[root],
        branchName=_SIDE_BRANCH,
        commitMessage="try a shorter prompt",
    )["versionId"]
    assert len({root, tip, side}) == 3, f"versions were not distinct: {[root, tip, side]!r}"

    # The side-branch version was written last, so the branchless read follows it.
    plain = _read_until(control, bundle_id, side)
    assert _prompt(plain) == "side branch prompt", f"branchless read held {_prompt(plain)!r}"
    assert plain["lineageMetadata"]["branchName"] == _SIDE_BRANCH, (
        f"branchless read's version lineage was {plain['lineageMetadata']!r}"
    )

    on_main = _read_until(control, bundle_id, tip, branch="mainline")
    assert _prompt(on_main) == "second mainline prompt", (
        f"branchName=mainline returned prompt {_prompt(on_main)!r}"
    )
    on_side = _read_until(control, bundle_id, side, branch=_SIDE_BRANCH)
    assert on_side["lineageMetadata"]["parentVersionIds"] == [root], (
        f"side version's lineage was {on_side['lineageMetadata']!r}, expected the root as parent"
    )

    # A later mainline write takes the branchless read back to mainline.
    newest = control.update_configuration_bundle(
        bundleId=bundle_id,
        components=_components("third mainline prompt"),
        parentVersionIds=[tip],
        commitMessage="third prompt on mainline",
    )["versionId"]
    again = _read_until(control, bundle_id, newest)
    assert _prompt(again) == "third mainline prompt", f"branchless read held {_prompt(again)!r}"
    assert again["lineageMetadata"]["branchName"] == "mainline", (
        f"the newest version's lineage was {again['lineageMetadata']!r}"
    )
    kept = _read_until(control, bundle_id, side, branch=_SIDE_BRANCH)
    assert _prompt(kept) == "side branch prompt", (
        f"the side branch moved to prompt {_prompt(kept)!r} after a mainline write"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
