"""update-documentation-part-replaces-the-whole-properties-map."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-documentation-part-replaces-the-whole-properties-map"
GROUP = "documentation"
SERVICES = ["apigateway"]

_TAG = {"sim2real": "update-documentation-part-replaces-the-whole-properties-map"}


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


def _listed_properties(apigw, api_id: str) -> dict:
    """Every documentation part of the API, id to its parsed properties, across all pages."""
    found, position = {}, None
    while True:
        kwargs = {"restApiId": api_id, "limit": 25}
        if position:
            kwargs["position"] = position
        page = apigw.get_documentation_parts(**kwargs)
        for part in page.get("items", []):
            found[part["id"]] = json.loads(part["properties"])
        position = page.get("position")
        if not position:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replacing /properties of a documentation part swaps in the new map whole: keys left out of
    it are dropped rather than merged, and a sibling part keeps its own properties.
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-docreplace-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))

    original = {"description": "Orders API", "summary": "order intake", "x-owner": "billing"}
    api_part = apigw.create_documentation_part(
        restApiId=api_id, location={"type": "API"}, properties=json.dumps(original),
    )["id"]
    sibling_props = {"description": "Root resource"}
    sibling = apigw.create_documentation_part(
        restApiId=api_id, location={"type": "RESOURCE", "path": "/"},
        properties=json.dumps(sibling_props),
    )["id"]

    replacement = {"description": "Orders API, revised", "x-audience": "partners"}
    updated = apigw.update_documentation_part(
        restApiId=api_id, documentationPartId=api_part,
        patchOperations=[{"op": "replace", "path": "/properties",
                          "value": json.dumps(replacement)}],
    )
    assert json.loads(updated["properties"]) == replacement, (
        f"update returned properties {updated['properties']!r}, expected exactly {replacement!r}"
    )

    reread = json.loads(
        apigw.get_documentation_part(restApiId=api_id, documentationPartId=api_part)["properties"]
    )
    assert reread == replacement, f"GetDocumentationPart returned {reread!r}"
    dropped = sorted(set(original) - set(replacement))
    assert not set(dropped) & set(reread), f"keys {dropped!r} survived the replace: {reread!r}"

    deadline = time.monotonic() + 60
    while True:
        listed = _listed_properties(apigw, api_id)
        if listed.get(api_part) == replacement or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed.get(api_part) == replacement, f"GetDocumentationParts shows {listed.get(api_part)!r}"
    assert listed.get(sibling) == sibling_props, (
        f"the untouched sibling part now holds {listed.get(sibling)!r}"
    )

    # A second replace with a single key leaves only that key.
    final = {"summary": "only this"}
    apigw.update_documentation_part(
        restApiId=api_id, documentationPartId=api_part,
        patchOperations=[{"op": "replace", "path": "/properties", "value": json.dumps(final)}],
    )
    last = json.loads(
        apigw.get_documentation_part(restApiId=api_id, documentationPartId=api_part)["properties"]
    )
    assert last == final, f"after the second replace the part holds {last!r}, expected {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
