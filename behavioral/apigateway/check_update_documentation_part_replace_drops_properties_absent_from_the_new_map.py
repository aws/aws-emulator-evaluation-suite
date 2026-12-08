"""update-documentation-part-replace-drops-properties-absent-from-the-new-map."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-documentation-part-replace-drops-properties-absent-from-the-new-map"
GROUP = "documentation"
SERVICES = ["apigateway"]

_FIRST = {"summary": "List the pets", "description": "Every pet in the store", "tags": ["pets"]}
_SECOND = {"summary": "List every pet"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_version(ag, api_id: str) -> None:
    """A documentation version a stage points at cannot be deleted, so the stage goes first."""
    ag.delete_stage(restApiId=api_id, stageName="docs")
    ag.delete_documentation_version(restApiId=api_id, documentationVersion="1")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replacing /properties swaps the whole map: fields the new value omits are gone from the
    part, from the listing and from the documented export of a stage, rather than merged in.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-documenting-api-quick-start-with-restapi.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-docpart-swap-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: ag.delete_rest_api(restApiId=a), "NotFoundException"))

    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    pets_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="pets")["id"]
    ag.put_method(restApiId=api_id, resourceId=pets_id, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(
        restApiId=api_id, resourceId=pets_id, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(restApiId=api_id, resourceId=pets_id, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=pets_id, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": "{}"},
    )

    location = {"type": "METHOD", "path": "/pets", "method": "GET"}
    part = ag.create_documentation_part(
        restApiId=api_id, location=location, properties=json.dumps(_FIRST),
    )
    part_id = part["id"]
    ctx.on_cleanup(_teardown(
        lambda p=part_id: ag.delete_documentation_part(restApiId=api_id, documentationPartId=p),
        "NotFoundException",
    ))
    assert json.loads(part["properties"]) == _FIRST, f"created properties were {part['properties']!r}"

    updated = ag.update_documentation_part(
        restApiId=api_id, documentationPartId=part_id,
        patchOperations=[{"op": "replace", "path": "/properties", "value": json.dumps(_SECOND)}],
    )
    assert json.loads(updated["properties"]) == _SECOND, (
        f"the update answered properties {updated['properties']!r}, expected only {_SECOND!r}"
    )

    stored = ag.get_documentation_part(restApiId=api_id, documentationPartId=part_id)
    assert json.loads(stored["properties"]) == _SECOND, (
        f"the stored part kept {stored['properties']!r}; a replace must drop description and tags"
    )

    listed = [
        p for page in ag.get_paginator("get_documentation_parts").paginate(
            restApiId=api_id, type="METHOD", path="/pets")
        for p in page["items"]
    ]
    assert [p["id"] for p in listed] == [part_id], (
        f"the METHOD listing for /pets held {len(listed)} part(s), expected exactly the one created"
    )
    assert json.loads(listed[0]["properties"]) == _SECOND, (
        f"the listing shows properties {listed[0]['properties']!r}, expected {_SECOND!r}"
    )

    ag.create_deployment(restApiId=api_id, stageName="docs")
    ag.create_documentation_version(restApiId=api_id, documentationVersion="1", stageName="docs")
    ctx.on_cleanup(_teardown(lambda: _drop_version(ag, api_id), "NotFoundException"))
    exported = json.loads(ag.get_export(
        restApiId=api_id, stageName="docs", exportType="swagger",
        parameters={"extensions": "documentation"}, accepts="application/json",
    )["body"].read())
    operation = exported["paths"]["/pets"]["get"]
    assert operation.get("summary") == _SECOND["summary"], (
        f"the export's GET /pets summary was {operation.get('summary')!r}, expected the replaced one"
    )
    assert "description" not in operation and "tags" not in operation, (
        f"the export's GET /pets still carries dropped fields: {sorted(operation)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
