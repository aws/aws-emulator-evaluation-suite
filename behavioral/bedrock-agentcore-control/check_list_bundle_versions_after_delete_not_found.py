"""list-bundle-versions-after-delete-not-found."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-bundle-versions-after-delete-not-found"
GROUP = "lifecycle"
SERVICES = ["bedrock-agentcore-control"]

COMPONENT = "sim2realReplyStyle"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _version_ids(client, bundle_id: str) -> set[str]:
    """Every versionId ListConfigurationBundleVersions returns, following nextToken."""
    found: set[str] = set()
    kwargs = {"bundleId": bundle_id, "maxResults": 10}
    while True:
        page = client.list_configuration_bundle_versions(**kwargs)
        found.update(v["versionId"] for v in page["versions"])
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


def _first_refusal(call, budget_s: float) -> tuple[str, str]:
    """Repeat ``call`` until it raises; return the (code, message) of that first error."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            answer = call()
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(
                f"still answered successfully after {budget_s:.0f}s of polling: {answer!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListConfigurationBundleVersions lists both versions of a live bundle; once that bundle is
    deleted the same call answers ResourceNotFoundException "Configuration bundle not found".

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListConfigurationBundleVersions.html
    """
    agentcore = ctx.client("bedrock-agentcore-control")
    name = ctx.unique_name("sim2reallv")

    created = agentcore.create_configuration_bundle(
        bundleName=name,
        components={COMPONENT: {"configuration": {"tone": "formal"}}},
        commitMessage="initial reply style",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(
        _teardown(
            lambda: agentcore.delete_configuration_bundle(bundleId=bundle_id),
            "ResourceNotFoundException",
        )
    )
    first = created["versionId"]

    second = agentcore.update_configuration_bundle(
        bundleId=bundle_id,
        parentVersionIds=[first],
        components={COMPONENT: {"configuration": {"tone": "casual"}}},
        commitMessage="casual reply style",
    )["versionId"]

    listed = _version_ids(agentcore, bundle_id)
    assert listed == {first, second}, (
        f"expected the live bundle to list exactly its 2 versions, got {len(listed)} ids "
        f"(first present: {first in listed}, second present: {second in listed})"
    )

    deleted = agentcore.delete_configuration_bundle(bundleId=bundle_id)
    assert deleted["bundleId"] == bundle_id, (
        f"DeleteConfigurationBundle echoed a different bundleId: {deleted['bundleId']!r}"
    )

    budget = max(30.0, min(180.0, ctx.time_left() - 60))
    got = _first_refusal(
        lambda: agentcore.list_configuration_bundle_versions(bundleId=bundle_id), budget
    )
    assert got == ("ResourceNotFoundException", "Configuration bundle not found"), (
        f"expected listing the versions of the deleted bundle to answer "
        f"('ResourceNotFoundException', 'Configuration bundle not found'), got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
