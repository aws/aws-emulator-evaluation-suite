"""create-configuration-bundle-commit-message-over-500-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-configuration-bundle-commit-message-over-500-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore-control"]

_BUNDLE_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")

_TOO_LONG_MSG = (
    "1 validation error detected: Value at 'commitMessage' failed to satisfy constraint: "
    "Member must have length less than or equal to 500"
)


def _bundle_label(ctx, prefix: str) -> str:
    """A unique bundle name; bundle names admit only letters, digits and underscores."""
    return "".join(c if c.isalnum() else "_" for c in ctx.unique_name(prefix))[:60]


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


def _bundle_names(client) -> set:
    pages = client.get_paginator("list_configuration_bundles").paginate()
    return {b["bundleName"] for page in pages for b in page["bundles"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateConfigurationBundle stores a 500-character commitMessage verbatim and refuses 501
    characters with ValidationException, creating no bundle under the refused name.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_CreateConfigurationBundle.html
    """
    cb = ctx.client("bedrock-agentcore-control")
    at_limit = ("limit-" * 84)[:500]
    over_limit = at_limit + "x"
    ok_name = _bundle_label(ctx, "sim2real-cm500-")
    bad_name = _bundle_label(ctx, "sim2real-cm501-")

    made = cb.create_configuration_bundle(
        bundleName=ok_name,
        components={"notifier": {"configuration": {"channel": "queue"}}},
        commitMessage=at_limit,
        tags={"sim2real": CHECK},
    )
    bundle_id = made["bundleId"]
    ctx.on_cleanup(lambda bid=bundle_id: _drop_bundle(cb, bid))
    assert _BUNDLE_ID.fullmatch(bundle_id), f"bundleId of {len(bundle_id)} chars does not match the id pattern"
    assert isinstance(made["versionId"], str) and made["versionId"], (
        f"create returned versionId {made['versionId']!r}, wanted a non-empty string"
    )

    stored = cb.get_configuration_bundle_version(bundleId=bundle_id, versionId=made["versionId"])
    kept = stored["lineageMetadata"]["commitMessage"]
    assert kept == at_limit, f"500-character commitMessage came back as {len(kept)} characters"

    def _create_over():
        resp = cb.create_configuration_bundle(
            bundleName=bad_name,
            components={"notifier": {"configuration": {"channel": "queue"}}},
            commitMessage=over_limit,
            tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(lambda bid=resp["bundleId"]: _drop_bundle(cb, bid))
        return resp

    got = _refusal(_create_over)
    assert got == ("ValidationException", _TOO_LONG_MSG), f"501-character commitMessage answered {got!r}"

    names = _bundle_names(cb)
    assert ok_name in names, "the bundle created at the limit is missing from ListConfigurationBundles"
    assert bad_name not in names, "a bundle exists under the name whose create was refused"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
