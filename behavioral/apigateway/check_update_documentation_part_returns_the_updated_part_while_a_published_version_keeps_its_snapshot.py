"""update-documentation-part-returns-the-updated-part-while-a-published-version-keeps-its-snapshot."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-documentation-part-returns-the-updated-part-while-a-published-version-keeps-its-snapshot"
GROUP = "documentation"
SERVICES = ["apigateway"]

_TAG = {"sim2real": "update-documentation-part-published-version-snapshot"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _exported_docs(apigw, api_id: str, stage: str) -> dict:
    """The stage's OpenAPI 2.0 export with documentation: its documentation extension object."""
    out = apigw.get_export(
        restApiId=api_id, stageName=stage, exportType="swagger",
        parameters={"extensions": "documentation"}, accepts="application/json",
    )
    doc = json.loads(out["body"].read())
    ext = doc.get("x-amazon-apigateway-documentation")
    assert isinstance(ext, dict), f"export carries no documentation extension: {sorted(doc)!r}"
    return ext


def _api_part_properties(ext: dict) -> list:
    return [p.get("properties") for p in ext.get("documentationParts", [])
            if p.get("location", {}).get("type") == "API"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateDocumentationPart answers 200 with the updated part, while the documentation version
    a stage already publishes keeps the text it was snapshotted with until a new version is made.
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-docsnap-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))

    root_id = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    apigw.put_method(restApiId=api_id, resourceId=root_id, httpMethod="GET",
                     authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=root_id, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    stage = "pub"
    apigw.create_deployment(restApiId=api_id, stageName=stage)

    first = {"description": "first published text"}
    part = apigw.create_documentation_part(
        restApiId=api_id, location={"type": "API"}, properties=json.dumps(first),
    )
    part_id = part["id"]
    apigw.create_documentation_version(restApiId=api_id, documentationVersion="1.0",
                                       stageName=stage)
    pinned = apigw.get_stage(restApiId=api_id, stageName=stage).get("documentationVersion")
    assert pinned == "1.0", f"stage documentationVersion is {pinned!r}, expected '1.0'"

    second = {"description": "second draft text"}
    updated = apigw.update_documentation_part(
        restApiId=api_id, documentationPartId=part_id,
        patchOperations=[{"op": "replace", "path": "/properties", "value": json.dumps(second)}],
    )
    status = updated["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"UpdateDocumentationPart answered HTTP {status}, expected 200"
    assert updated["id"] == part_id, "the update response names a different part id"
    assert updated["location"]["type"] == "API", f"update response location {updated['location']!r}"
    assert json.loads(updated["properties"]) == second, (
        f"update response properties {updated['properties']!r}, expected {second!r}"
    )
    live = apigw.get_documentation_part(restApiId=api_id, documentationPartId=part_id)
    assert (live["id"], json.loads(live["properties"])) == (part_id, second), (
        f"GetDocumentationPart returned properties {live['properties']!r}"
    )

    published = _exported_docs(apigw, api_id, stage)
    assert published.get("version") == "1.0", f"export documentation version {published.get('version')!r}"
    assert _api_part_properties(published) == [first], (
        f"the published 1.0 snapshot shows API properties {_api_part_properties(published)!r}, "
        f"expected the pre-update {first!r}"
    )

    apigw.create_documentation_version(restApiId=api_id, documentationVersion="2.0",
                                       stageName=stage)
    republished = _exported_docs(apigw, api_id, stage)
    assert republished.get("version") == "2.0", (
        f"export documentation version {republished.get('version')!r} after publishing 2.0"
    )
    assert _api_part_properties(republished) == [second], (
        f"the 2.0 snapshot shows API properties {_api_part_properties(republished)!r}, "
        f"expected the updated {second!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
