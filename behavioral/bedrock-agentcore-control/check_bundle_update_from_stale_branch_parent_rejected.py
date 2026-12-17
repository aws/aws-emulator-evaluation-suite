"""bundle-update-from-stale-branch-parent-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bundle-update-from-stale-branch-parent-rejected"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]

_PART = "toolSettings"


def _bundle_name(ctx) -> str:
    """A unique bundle name in the letters, digits and underscores the name pattern allows."""
    raw = ctx.unique_name("sim2real-stale-")
    return "".join(c if c.isalnum() else "_" for c in raw)[:60]


def _components(mode: str) -> dict:
    return {_PART: {"configuration": {"mode": mode}}}


def _refusal(call) -> tuple:
    """``(code, message)`` of the error ``call`` raises; a success raises naming its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was accepted, answering {answer!r}")


def _version_ids(control, bundle_id: str) -> set:
    ids, token = set(), None
    while True:
        kwargs = {"bundleId": bundle_id, "maxResults": 20}
        if token:
            kwargs["nextToken"] = token
        page = control.list_configuration_bundle_versions(**kwargs)
        ids.update(v["versionId"] for v in page["versions"])
        token = page.get("nextToken")
        if not token:
            return ids


def _wait_for(read, done, what: str, budget_s: float = 60.0):
    """Read until ``done(answer)`` holds; raise naming the last answer when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last answer {answer!r}")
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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a branch that already exists, an update whose first parent is not the branch's newest
    version is refused with ConflictException and adds no version; from the newest it succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-update.html
    """
    control = ctx.client("bedrock-agentcore-control")

    created = control.create_configuration_bundle(
        bundleName=_bundle_name(ctx),
        components=_components("strict"),
        commitMessage="strict mode",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(lambda bid=bundle_id: _delete_bundle(control, bid))
    first = created["versionId"]

    second = control.update_configuration_bundle(
        bundleId=bundle_id, components=_components("relaxed"), parentVersionIds=[first],
        branchName="mainline", commitMessage="relaxed mode",
    )["versionId"]
    _wait_for(
        lambda: control.get_configuration_bundle(bundleId=bundle_id),
        lambda a: a["versionId"] == second,
        "mainline advancing to the second version",
    )

    code, message = _refusal(
        lambda: control.update_configuration_bundle(
            bundleId=bundle_id, components=_components("audit"), parentVersionIds=[first],
            branchName="mainline", commitMessage="audit mode",
        )
    )
    assert (code, message) == (
        "ConflictException",
        f"First parent must be latest version on branch 'mainline'. "
        f"Expected: {second}, got: {first}",
    ), f"an update from the superseded parent answered {code!r}: {message!r}"

    assert _version_ids(control, bundle_id) == {first, second}, (
        f"the refused update still added a version: {sorted(_version_ids(control, bundle_id))!r}"
    )
    still = control.get_configuration_bundle(bundleId=bundle_id)
    assert still["versionId"] == second, (
        f"after the refusal mainline points at {still['versionId']!r}, expected the second version"
    )
    assert still["components"][_PART]["configuration"]["mode"] == "relaxed", (
        f"after the refusal mainline holds {still['components']!r}"
    )

    third = control.update_configuration_bundle(
        bundleId=bundle_id, components=_components("audit"), parentVersionIds=[second],
        branchName="mainline", commitMessage="audit mode",
    )["versionId"]
    advanced = _wait_for(
        lambda: control.get_configuration_bundle(bundleId=bundle_id),
        lambda a: a["versionId"] == third,
        "mainline advancing to the version written from the newest parent",
    )
    assert advanced["components"][_PART]["configuration"]["mode"] == "audit", (
        f"the accepted update left mainline holding {advanced['components']!r}"
    )
    assert advanced["lineageMetadata"]["parentVersionIds"] == [second], (
        f"the accepted version's parents were {advanced['lineageMetadata']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
