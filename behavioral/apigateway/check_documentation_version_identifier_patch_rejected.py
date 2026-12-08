"""documentation-version-identifier-patch-rejected."""
from __future__ import annotations

import random
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "documentation-version-identifier-patch-rejected"
GROUP = "documentation"
SERVICES = ["apigateway"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _throttle_safe(fn, *, attempts=8):
    """Run ``fn``, backing off only on TooManyRequestsException, the per-account call rate."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "TooManyRequestsException":
                raise
            if attempt == attempts - 1:
                raise
            time.sleep(min(8.0, 0.5 * (2 ** attempt)) + random.uniform(0, 0.3))
    raise AssertionError("unreachable: the last attempt returns or raises")


def _gone_ok(fn):
    """A teardown that treats NotFoundException as already deleted and raises anything else."""
    def undo():
        try:
            _throttle_safe(fn)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NotFoundException":
                raise
    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A documentation version accepts a patch of its description only: replacing /version is
    refused, the snapshot keeps its identifier, and no version under the new name appears.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_UpdateDocumentationVersion.html
    """
    ag = ctx.client("apigateway")
    api_id = _throttle_safe(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-docver-"),
        description="sim2real documentation version identifier",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_gone_ok(lambda: ag.delete_rest_api(restApiId=api_id)))

    part_id = _throttle_safe(lambda: ag.create_documentation_part(
        restApiId=api_id, location={"type": "API"}, properties='{"description": "orders api"}',
    ))["id"]
    ctx.on_cleanup(_gone_ok(
        lambda: ag.delete_documentation_part(restApiId=api_id, documentationPartId=part_id)))

    _throttle_safe(lambda: ag.create_documentation_version(
        restApiId=api_id, documentationVersion="rel-1", description="first cut",
    ))
    ctx.on_cleanup(_gone_ok(
        lambda: ag.delete_documentation_version(restApiId=api_id, documentationVersion="rel-1")))

    # The legal neighbour: the description is the one patchable property.
    patched = ag.update_documentation_version(
        restApiId=api_id, documentationVersion="rel-1",
        patchOperations=[{"op": "replace", "path": "/description", "value": "second cut"}],
    )
    assert (patched["version"], patched["description"]) == ("rel-1", "second cut"), (
        f"patching /description answered {patched['version']!r}, {patched['description']!r}"
    )

    got = _refusal(lambda: ag.update_documentation_version(
        restApiId=api_id, documentationVersion="rel-1",
        patchOperations=[{"op": "replace", "path": "/version", "value": "rel-2"}],
    ))
    expected = (
        "BadRequestException",
        "Invalid patch path  '/version' specified for op 'replace'. Must be one of: [/description]",
    )
    assert got == expected, f"patching /version answered {got!r}, expected {expected!r}"

    kept = ag.get_documentation_version(restApiId=api_id, documentationVersion="rel-1")
    assert (kept["version"], kept["description"]) == ("rel-1", "second cut"), (
        f"after the refused patch the snapshot reads {kept['version']!r}, {kept['description']!r}"
    )
    missing = _refusal(
        lambda: ag.get_documentation_version(restApiId=api_id, documentationVersion="rel-2"))
    assert missing == ("NotFoundException", "Invalid Documentation version specified"), (
        f"reading the name the refused patch proposed answered {missing!r}"
    )
    listed = sorted(
        v["version"] for v in ag.get_documentation_versions(restApiId=api_id, limit=500)["items"]
    )
    assert listed == ["rel-1"], f"the API lists documentation versions {listed!r}, expected rel-1 only"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
