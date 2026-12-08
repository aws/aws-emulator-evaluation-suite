"""documentation-part-without-path-is-root-so-explicit-root-duplicate-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "documentation-part-without-path-is-root-so-explicit-root-duplicate-rejected"
GROUP = "documentation"
SERVICES = ["apigateway"]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_api(apigw, api_id):
    """DeleteRestApi is rate limited per account: a throttled delete backs off, a bounded number of times."""

    def undo():
        pause = 2.0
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
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return undo


def _drop_part(apigw, api_id, part_id):
    def undo():
        try:
            apigw.delete_documentation_part(restApiId=api_id, documentationPartId=part_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _resource_parts(apigw, api_id):
    """{id: (path, properties)} of every RESOURCE documentation part of the API, all pages."""
    found, position = {}, None
    while True:
        page_args = {"restApiId": api_id, "type": "RESOURCE", "limit": 25}
        if position:
            page_args["position"] = position
        page = apigw.get_documentation_parts(**page_args)
        for part in page.get("items", []):
            found[part["id"]] = (part["location"].get("path"), part["properties"])
        position = page.get("position")
        if not position:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A RESOURCE documentation part created without a path documents the root resource "/", so a
    second part naming path "/" explicitly is a ConflictException, while one for "/items" is accepted.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_DocumentationPartLocation.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-docroot-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    apigw.create_resource(restApiId=api_id, parentId=root, pathPart="items")

    root_text = json.dumps({"description": "entry point of the catalog"})
    pathless = apigw.create_documentation_part(
        restApiId=api_id, location={"type": "RESOURCE"}, properties=root_text,
    )
    root_part = pathless["id"]
    ctx.on_cleanup(_drop_part(apigw, api_id, root_part))
    assert pathless["location"].get("path") == "/", (
        f"a RESOURCE part sent without a path was placed at {pathless['location']!r}, expected path '/'"
    )
    fetched = apigw.get_documentation_part(restApiId=api_id, documentationPartId=root_part)
    assert (fetched["location"].get("type"), fetched["location"].get("path")) == ("RESOURCE", "/"), (
        f"GetDocumentationPart read location {fetched['location']!r}, expected RESOURCE at '/'"
    )

    items_text = json.dumps({"description": "the item collection"})
    neighbour = apigw.create_documentation_part(
        restApiId=api_id, location={"type": "RESOURCE", "path": "/items"}, properties=items_text,
    )
    items_part = neighbour["id"]
    ctx.on_cleanup(_drop_part(apigw, api_id, items_part))

    got = _refusal(lambda: apigw.create_documentation_part(
        restApiId=api_id, location={"type": "RESOURCE", "path": "/"},
        properties=json.dumps({"description": "a second root description"}),
    ))
    expected = (
        "ConflictException",
        "Documentation part already exists for the specified location: type 'RESOURCE', path '/'.",
    )
    assert got == expected, f"an explicit '/' part beside the pathless one answered {got!r}, expected {expected!r}"

    listed = _resource_parts(apigw, api_id)
    want = {root_part: ("/", root_text), items_part: ("/items", items_text)}
    assert listed == want, (
        f"after the refused duplicate the API lists RESOURCE parts {sorted(listed.values())!r}, "
        f"expected only {sorted(want.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
