"""delete-configuration-bundle-malformed-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-configuration-bundle-malformed-id-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

BUNDLE_ID_SHAPE = r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}"

ID_PATTERN_MESSAGE = (
    "1 validation error detected: Value at 'bundleId' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: [a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteConfigurationBundle addressed by the bundle's name, not its id, is a 400 ValidationException.

    The bundle survives the refusal; the same delete by its id then removes it.
    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_DeleteConfigurationBundle.html
    """
    client = ctx.client("bedrock-agentcore-control")
    name = ctx.unique_name("sim2real_cbx_")
    created = client.create_configuration_bundle(
        bundleName=name,
        components={"guard": {"configuration": {"enabled": True}}},
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_configuration_bundle(bundleId=bundle_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(BUNDLE_ID_SHAPE, bundle_id), f"bundleId {bundle_id!r} is outside the id pattern"

    try:
        resp = client.delete_configuration_bundle(bundleId=name)
    except ClientError as err:
        code = err.response["Error"]["Code"]
        message = err.response["Error"].get("Message", "")
        status = err.response["ResponseMetadata"]["HTTPStatusCode"]
    else:
        raise AssertionError(f"expected a delete by bare name to be refused, got {resp!r}")
    assert (code, message) == ("ValidationException", ID_PATTERN_MESSAGE), (
        f"expected ValidationException {ID_PATTERN_MESSAGE!r}, got {code!r} {message!r}"
    )
    assert status == 400, f"expected HTTP 400 for the refused delete, got {status!r}"

    survivor = client.get_configuration_bundle(bundleId=bundle_id)
    assert survivor["versionId"] == created["versionId"], (
        f"expected the bundle intact at {created['versionId']!r} after the refusal, got "
        f"{survivor['versionId']!r}"
    )
    assert survivor["bundleName"] == name, f"expected bundleName {name!r}, got {survivor['bundleName']!r}"

    deleted = client.delete_configuration_bundle(bundleId=bundle_id)
    assert deleted["bundleId"] == bundle_id, "the delete by id answered for a different bundle"

    gone = _not_found_within(lambda: client.get_configuration_bundle(bundleId=bundle_id))
    assert gone == ("ResourceNotFoundException", "Configuration bundle not found"), (
        f"expected the deleted bundle to read ResourceNotFoundException "
        f"'Configuration bundle not found', got {gone!r}"
    )


def _not_found_within(read, timeout_s=120.0):
    """(code, message) once read() is refused; deletion completes in the background."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            last = read()
        except ClientError as err:
            return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
        if time.monotonic() >= deadline:
            raise AssertionError(f"bundle still readable after {timeout_s}s: {last.get('versionId')!r}")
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
