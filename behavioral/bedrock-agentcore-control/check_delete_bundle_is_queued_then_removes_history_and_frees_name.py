"""delete-bundle-is-queued-then-removes-history-and-frees-name."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-bundle-is-queued-then-removes-history-and-frees-name"
GROUP = "lifecycle"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "memorySettings"
_MISSING = "Configuration bundle not found"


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _await_missing(fn, *, budget_s=180.0):
    """Poll ``fn`` until it is refused, then return (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"bundle still readable {budget_s:.0f}s after its delete was accepted")
        time.sleep(2)


def _create(client, name, depth):
    return client.create_configuration_bundle(
        bundleName=name,
        components={_COMPONENT: {"configuration": {"windowTurns": depth}}},
        commitMessage=f"window of {depth} turns",
    )


@tags("axis:happy-path", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteConfigurationBundle answers 202 with status DELETING; once done, the bundle and every
    version read ResourceNotFoundException, and its name creates a fresh bundle with no old history.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-delete.html
    """
    client = ctx.client("bedrock-agentcore-control")
    name = ctx.unique_name("bundle_reuse_")

    first = _create(client, name, 4)
    old_id = first["bundleId"]
    ctx.on_cleanup(_gone_ok(lambda bid=old_id: client.delete_configuration_bundle(bundleId=bid)))
    old_head = client.update_configuration_bundle(
        bundleId=old_id,
        parentVersionIds=[first["versionId"]],
        components={_COMPONENT: {"configuration": {"windowTurns": 8}}},
        commitMessage="window of 8 turns",
    )["versionId"]

    accepted = client.delete_configuration_bundle(bundleId=old_id)
    status_code = accepted["ResponseMetadata"]["HTTPStatusCode"]
    assert status_code == 202, f"expected DeleteConfigurationBundle to answer 202, got {status_code!r}"
    assert accepted["status"] == "DELETING", (
        f"expected the delete to report status DELETING, got {accepted['status']!r}"
    )
    assert accepted["bundleId"] == old_id, "expected the delete to echo the deleted bundle's id"

    got = _await_missing(lambda: client.get_configuration_bundle(bundleId=old_id))
    assert got == ("ResourceNotFoundException", _MISSING), (
        f"expected the deleted bundle to read ResourceNotFoundException {_MISSING!r}, got {got!r}"
    )
    for version_id in (first["versionId"], old_head):
        got = _refusal(
            lambda vid=version_id: client.get_configuration_bundle_version(
                bundleId=old_id, versionId=vid
            )
        )
        assert got == ("ResourceNotFoundException", _MISSING), (
            f"expected a version of the deleted bundle to read ResourceNotFoundException, got {got!r}"
        )
    got = _refusal(lambda: client.list_configuration_bundle_versions(bundleId=old_id))
    assert got == ("ResourceNotFoundException", _MISSING), (
        f"expected the deleted bundle's version listing to be refused, got {got!r}"
    )

    second = _create(client, name, 16)
    new_id = second["bundleId"]
    ctx.on_cleanup(_gone_ok(lambda bid=new_id: client.delete_configuration_bundle(bundleId=bid)))
    assert new_id != old_id, "expected the reused name to mint a new bundle id"

    deadline = time.monotonic() + 60
    while True:
        history = client.list_configuration_bundle_versions(bundleId=new_id, maxResults=100)
        ids = [v["versionId"] for v in history["versions"]]
        if ids:
            break
        if time.monotonic() > deadline:
            raise AssertionError("expected the new bundle's first version to be listed within 60s")
        time.sleep(2)
    assert ids == [second["versionId"]], (
        f"expected the new bundle to hold only its own first version, got {len(ids)} version(s)"
    )
    current = client.get_configuration_bundle(bundleId=new_id)
    turns = current["components"][_COMPONENT]["configuration"]["windowTurns"]
    assert turns == 16, f"expected the new bundle to carry windowTurns 16, got {turns!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
