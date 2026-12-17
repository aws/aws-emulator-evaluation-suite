"""delete-configuration-bundle-by-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-configuration-bundle-by-name-rejected"
GROUP = "identity"
SERVICES = ["bedrock-agentcore-control"]

_ID_PATTERN_MSG = (
    "1 validation error detected: Value at 'bundleId' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: [a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}"
)
_GONE_MSG = "Configuration bundle not found"
_BUNDLE_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")
_STATUSES = {"ACTIVE", "CREATING", "CREATE_FAILED", "UPDATING", "UPDATE_FAILED", "DELETING", "DELETE_FAILED"}


def _bundle_label(ctx) -> str:
    """A unique bundle name; bundle names admit only letters, digits and underscores."""
    return "".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2real-delname-"))[:60]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_bundle(client, bundle_id: str) -> None:
    """Delete the bundle and wait, bounded, until a read reports it gone."""
    try:
        client.delete_configuration_bundle(bundleId=bundle_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45
    while True:
        try:
            client.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("configuration bundle still readable 45s after its delete")
        time.sleep(2)


def _gone_code(read, budget_s: float = 90.0):
    """Poll ``read`` until it is refused, then return (code, message); deletion is asynchronous."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as err:
            return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted bundle was still readable after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteConfigurationBundle addresses a bundle only by its minted bundleId: the bundle's name is
    refused by the id pattern and deletes nothing, while the id removes the bundle and every version.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-delete.html
    """
    cb = ctx.client("bedrock-agentcore-control")
    name = _bundle_label(ctx)

    made = cb.create_configuration_bundle(
        bundleName=name,
        components={"orderRouter": {"configuration": {"region_hint": "west", "retries": 2}}},
        commitMessage="first cut of routing settings",
        tags={"sim2real": CHECK},
    )
    bundle_id = made["bundleId"]
    first_version = made["versionId"]
    ctx.on_cleanup(lambda bid=bundle_id: _drop_bundle(cb, bid))

    assert _BUNDLE_ID.fullmatch(bundle_id) and bundle_id.startswith(name + "-"), (
        f"bundleId should be the name plus a 10-character minted suffix; name has {len(name)} chars, "
        f"id has {len(bundle_id)} chars"
    )
    assert isinstance(first_version, str) and first_version, (
        f"create returned versionId {first_version!r}, wanted a non-empty string"
    )
    before = cb.get_configuration_bundle(bundleId=bundle_id)
    assert before["bundleName"] == name, f"read back bundleName {before['bundleName']!r}, wanted {name!r}"

    got = _refusal(lambda: cb.delete_configuration_bundle(bundleId=name))
    assert got == ("ValidationException", _ID_PATTERN_MSG), (
        f"deleting by bundle name answered {got!r}, wanted ValidationException with the id pattern message"
    )

    after = cb.get_configuration_bundle(bundleId=bundle_id)
    assert after["versionId"] == first_version, (
        f"after the refused delete the latest version changed to {after['versionId']!r}"
    )
    assert after["components"]["orderRouter"]["configuration"] == {"region_hint": "west", "retries": 2}, (
        f"after the refused delete the component read {after['components']!r}"
    )

    deleted = cb.delete_configuration_bundle(bundleId=bundle_id)
    assert deleted["bundleId"] == bundle_id, "delete by id echoed a different bundleId"
    assert deleted["status"] in _STATUSES, f"delete by id reported status {deleted['status']!r}, outside the status enum"

    got = _gone_code(lambda: cb.get_configuration_bundle(bundleId=bundle_id))
    assert got == ("ResourceNotFoundException", _GONE_MSG), f"reading the deleted bundle answered {got!r}"

    got = _refusal(lambda: cb.list_configuration_bundle_versions(bundleId=bundle_id))
    assert got == ("ResourceNotFoundException", _GONE_MSG), (
        f"listing versions of the deleted bundle answered {got!r}; its version history should be gone"
    )
    got = _refusal(lambda: cb.get_configuration_bundle_version(bundleId=bundle_id, versionId=first_version))
    assert got == ("ResourceNotFoundException", _GONE_MSG), (
        f"reading the first version of the deleted bundle answered {got!r}"
    )
    got = _refusal(
        lambda: cb.update_configuration_bundle(
            bundleId=bundle_id,
            components={"orderRouter": {"configuration": {"region_hint": "east", "retries": 3}}},
            parentVersionIds=[first_version],
            commitMessage="update after delete",
        )
    )
    assert got == ("ResourceNotFoundException", _GONE_MSG), f"updating the deleted bundle answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
