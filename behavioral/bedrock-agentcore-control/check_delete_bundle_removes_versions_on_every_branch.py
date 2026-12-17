"""delete-bundle-removes-versions-on-every-branch."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-bundle-removes-versions-on-every-branch"
GROUP = "lifecycle"
SERVICES = ["bedrock-agentcore-control"]

COMPONENT = "sim2realRetrievalSettings"
SIDE_BRANCH = "experiment"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _wait_gone(client, bundle_id: str, budget_s: float) -> None:
    """Poll GetConfigurationBundle until it answers ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            client.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"bundle still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _bundle_ids(client) -> set[str]:
    found: set[str] = set()
    kwargs: dict = {"maxResults": 50}
    while True:
        page = client.list_configuration_bundles(**kwargs)
        found.update(b["bundleId"] for b in page["bundles"])
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


def _version_ids(client, bundle_id: str) -> set[str]:
    found: set[str] = set()
    kwargs = {"bundleId": bundle_id}
    while True:
        page = client.list_configuration_bundle_versions(**kwargs)
        found.update(v["versionId"] for v in page["versions"])
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteConfigurationBundle answers DELETING, then every version on mainline and on a side
    branch reads ResourceNotFoundException, and the freed name makes a fresh one-version bundle.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-delete.html
    """
    agentcore = ctx.client("bedrock-agentcore-control")
    name = ctx.unique_name("sim2realdb")

    created = agentcore.create_configuration_bundle(
        bundleName=name,
        components={COMPONENT: {"configuration": {"top_k": 3}}},
        commitMessage="retrieve three passages",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(
        _teardown(
            lambda: agentcore.delete_configuration_bundle(bundleId=bundle_id),
            "ResourceNotFoundException",
        )
    )
    root = created["versionId"]

    mainline_next = agentcore.update_configuration_bundle(
        bundleId=bundle_id,
        parentVersionIds=[root],
        components={COMPONENT: {"configuration": {"top_k": 5}}},
        commitMessage="retrieve five passages",
    )["versionId"]
    side = agentcore.update_configuration_bundle(
        bundleId=bundle_id,
        parentVersionIds=[root],
        branchName=SIDE_BRANCH,
        components={COMPONENT: {"configuration": {"top_k": 8}}},
        commitMessage="try eight passages",
    )["versionId"]

    side_head = agentcore.get_configuration_bundle(bundleId=bundle_id, branchName=SIDE_BRANCH)
    assert side_head["versionId"] == side, (
        f"expected the side branch head to be the version just committed on it, "
        f"got a different versionId (matches root: {side_head['versionId'] == root})"
    )
    side_top_k = side_head["components"][COMPONENT]["configuration"]["top_k"]
    assert side_top_k == 8, f"expected the side branch head to hold top_k 8, got {side_top_k!r}"

    deleted = agentcore.delete_configuration_bundle(bundleId=bundle_id)
    assert (deleted["bundleId"], deleted["status"]) == (bundle_id, "DELETING"), (
        f"expected DeleteConfigurationBundle to answer the bundle id with status 'DELETING', "
        f"got status {deleted['status']!r} (same id: {deleted['bundleId'] == bundle_id})"
    )

    _wait_gone(agentcore, bundle_id, max(30.0, min(180.0, ctx.time_left() - 90)))

    for label, version in (("root", root), ("mainline", mainline_next), ("side", side)):
        got = _refusal(
            lambda v=version: agentcore.get_configuration_bundle_version(
                bundleId=bundle_id, versionId=v
            )
        )
        assert got == ("ResourceNotFoundException", "Configuration bundle not found"), (
            f"expected the {label} version of the deleted bundle to answer "
            f"('ResourceNotFoundException', 'Configuration bundle not found'), got {got!r}"
        )
    branch_read = _refusal(
        lambda: agentcore.get_configuration_bundle(bundleId=bundle_id, branchName=SIDE_BRANCH)
    )
    assert branch_read == ("ResourceNotFoundException", "Configuration bundle not found"), (
        f"expected the side branch of the deleted bundle to answer "
        f"('ResourceNotFoundException', 'Configuration bundle not found'), got {branch_read!r}"
    )
    assert bundle_id not in _bundle_ids(agentcore), (
        "expected ListConfigurationBundles to stop listing the deleted bundle"
    )

    reborn = agentcore.create_configuration_bundle(
        bundleName=name,
        components={COMPONENT: {"configuration": {"top_k": 1}}},
        commitMessage="retrieve one passage",
        tags={"sim2real": CHECK},
    )
    reborn_id = reborn["bundleId"]
    ctx.on_cleanup(
        _teardown(
            lambda: agentcore.delete_configuration_bundle(bundleId=reborn_id),
            "ResourceNotFoundException",
        )
    )
    fresh = agentcore.get_configuration_bundle(bundleId=reborn_id)
    assert fresh["bundleName"] == name, (
        f"expected the new bundle to carry the freed name, got {fresh['bundleName']!r}"
    )
    history = _version_ids(agentcore, reborn_id)
    assert history == {reborn["versionId"]}, (
        f"expected the new bundle to hold only its own first version, got {len(history)} ids "
        f"({sum(x in history for x in (root, mainline_next, side))} of them from the deleted bundle)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
