"""documentation-version-rename-through-patch-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "documentation-version-rename-through-patch-rejected"
GROUP = "documentation"
SERVICES = ["apigateway"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but returned {out!r}")


def _drop_api(apigw, api_id):
    """Delete the REST API, backing off while the account-level delete rate refuses it."""
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A documentation version's identifier is fixed: a patch replacing /version is refused and
    the snapshot stays under its old name, while a /description replace on it is applied.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/patch-operations.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-docver-"),
        description="sim2real documentation version rename",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(apigw, a))

    apigw.create_documentation_part(
        restApiId=api_id, location={"type": "API"},
        properties=json.dumps({"description": "orders API"}),
    )
    original, renamed = "v1.0", "v2.0"
    apigw.create_documentation_version(
        restApiId=api_id, documentationVersion=original, description="first snapshot"
    )

    code, message = _refusal(lambda: apigw.update_documentation_version(
        restApiId=api_id, documentationVersion=original,
        patchOperations=[{"op": "replace", "path": "/version", "value": renamed}],
    ))
    assert (code, message) == (
        "BadRequestException",
        "Invalid patch path  '/version' specified for op 'replace'. Must be one of: [/description]",
    ), f"replacing /version gave {code!r}: {message!r}"

    kept = apigw.get_documentation_version(restApiId=api_id, documentationVersion=original)
    assert (kept["version"], kept["description"]) == (original, "first snapshot"), (
        f"the refused patch changed the snapshot: {kept['version']!r} / {kept['description']!r}"
    )
    code, message = _refusal(lambda: apigw.get_documentation_version(
        restApiId=api_id, documentationVersion=renamed))
    assert (code, message) == ("NotFoundException", "Invalid Documentation version specified"), (
        f"reading the name the refused patch asked for gave {code!r}: {message!r}"
    )

    updated = apigw.update_documentation_version(
        restApiId=api_id, documentationVersion=original,
        patchOperations=[{"op": "replace", "path": "/description", "value": "reviewed snapshot"}],
    )
    assert updated["description"] == "reviewed snapshot", (
        f"the /description replace returned description {updated.get('description')!r}"
    )
    pages = apigw.get_paginator("get_documentation_versions").paginate(restApiId=api_id)
    listed = {v["version"]: v.get("description") for p in pages for v in p["items"]}
    assert listed == {original: "reviewed snapshot"}, (
        f"the API's documentation versions are {listed!r}, expected only {original!r} "
        "with the replaced description"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
