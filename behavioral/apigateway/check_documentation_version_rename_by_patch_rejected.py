"""documentation-version-rename-by-patch-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "documentation-version-rename-by-patch-rejected"
GROUP = "documentation"
SERVICES = ["apigateway"]

_VERSION = "2.4.0"


def _paced(fn, attempts: int = 8):
    """Call ``fn``, waiting out the control plane's per-account request pacing between tries."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(20.0, 2.0 * 2 ** attempt))
    raise AssertionError("unreachable")


def _drop_api(ag, api_id: str) -> None:
    try:
        _paced(lambda: ag.delete_rest_api(restApiId=api_id))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A documentation version's name is fixed: a patch replacing /version is refused and the
    version keeps its name, while the same call patching /description returns the updated version.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_UpdateDocumentationVersion.html
    """
    ag = ctx.client("apigateway")
    api_id = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-docver-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(lambda: _drop_api(ag, api_id))

    ag.create_documentation_part(
        restApiId=api_id, location={"type": "API"},
        properties=json.dumps({"summary": "inventory lookups"}),
    )
    made = ag.create_documentation_version(
        restApiId=api_id, documentationVersion=_VERSION, description="first cut",
    )

    code, message = _refusal(lambda: ag.update_documentation_version(
        restApiId=api_id, documentationVersion=_VERSION,
        patchOperations=[{"op": "replace", "path": "/version", "value": "9.9.9"}],
    ))
    # AWS's message carries two spaces after "path".
    expected = (
        "BadRequestException",
        "Invalid patch path  '/version' specified for op 'replace'. Must be one of: [/description]",
    )
    assert (code, message) == expected, (
        f"replacing /version was refused with {(code, message)!r}"
    )
    gone = _refusal(lambda: ag.get_documentation_version(
        restApiId=api_id, documentationVersion="9.9.9"))
    assert gone == ("NotFoundException", "Invalid Documentation version specified"), (
        f"reading the would-be name answered {gone!r}"
    )
    kept = ag.get_documentation_version(restApiId=api_id, documentationVersion=_VERSION)
    assert (kept["version"], kept.get("description")) == (_VERSION, "first cut"), (
        f"the refused patch changed the version to {kept!r}"
    )

    updated = ag.update_documentation_version(
        restApiId=api_id, documentationVersion=_VERSION,
        patchOperations=[{"op": "replace", "path": "/description", "value": "second cut"}],
    )
    assert (updated["version"], updated.get("description")) == (_VERSION, "second cut"), (
        f"the description patch answered {updated!r}"
    )
    assert updated["createdDate"] == made["createdDate"], (
        f"the update moved createdDate from {made['createdDate']!r} to {updated['createdDate']!r}"
    )
    listed = {
        v["version"]: v.get("description")
        for page in ag.get_paginator("get_documentation_versions").paginate(restApiId=api_id)
        for v in page["items"]
    }
    assert listed == {_VERSION: "second cut"}, f"GetDocumentationVersions listed {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
