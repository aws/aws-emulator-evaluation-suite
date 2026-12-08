"""documentation-part-explicit-root-after-pathless-part-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "documentation-part-explicit-root-after-pathless-part-rejected"
GROUP = "documentation"
SERVICES = ["apigateway"]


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


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _resource_parts(ag, api_id):
    """``{part id: (path, description)}`` of every RESOURCE documentation part of the API."""
    found, position = {}, None
    while True:
        kwargs = {"restApiId": api_id, "type": "RESOURCE", "limit": 100}
        if position:
            kwargs["position"] = position
        page = ag.get_documentation_parts(**kwargs)
        for part in page.get("items", []):
            found[part["id"]] = (part["location"].get("path"),
                                 json.loads(part["properties"])["description"])
        position = page.get("position")
        if not position:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A RESOURCE documentation part created with no path lands on the root, so an explicit '/'
    part is refused as a duplicate location until the pathless one is deleted.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-documenting-api-quick-start-with-restapi.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-docroot-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    child = ag.create_resource(restApiId=api_id, parentId=root, pathPart="branch")["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_resource(restApiId=api_id, resourceId=child),
                             "NotFoundException"))

    def _part(location, description):
        made = ag.create_documentation_part(restApiId=api_id, location=location,
                                            properties=json.dumps({"description": description}))
        ctx.on_cleanup(_teardown(
            lambda pid=made["id"]: ag.delete_documentation_part(restApiId=api_id,
                                                                documentationPartId=pid),
            "NotFoundException"))
        return made

    pathless = _part({"type": "RESOURCE"}, "documented without a path")
    assert pathless["location"].get("path") == "/", (
        f"a pathless RESOURCE part was placed at {pathless['location'].get('path')!r}, not '/'"
    )
    read = ag.get_documentation_part(restApiId=api_id, documentationPartId=pathless["id"])
    assert read["location"].get("path") == "/", (
        f"reading the pathless part back gives path {read['location'].get('path')!r}, not '/'"
    )

    branch = _part({"type": "RESOURCE", "path": "/branch"}, "the branch resource")
    assert branch["location"].get("path") == "/branch", (
        f"an explicit '/branch' part was placed at {branch['location'].get('path')!r}"
    )

    got = _refusal(lambda: _part({"type": "RESOURCE", "path": "/"}, "explicit root"))
    want = ("ConflictException",
            "Documentation part already exists for the specified location: type 'RESOURCE', "
            "path '/'.")
    assert got == want, f"an explicit '/' part beside the pathless one gave {got!r}, expected {want!r}"

    parts = _resource_parts(ag, api_id)
    expected = {pathless["id"]: ("/", "documented without a path"),
                branch["id"]: ("/branch", "the branch resource")}
    assert parts == expected, f"after the refusal the API's RESOURCE parts are {parts!r}"

    ag.delete_documentation_part(restApiId=api_id, documentationPartId=pathless["id"])
    explicit = _part({"type": "RESOURCE", "path": "/"}, "explicit root")
    parts = _resource_parts(ag, api_id)
    expected = {explicit["id"]: ("/", "explicit root"),
                branch["id"]: ("/branch", "the branch resource")}
    assert parts == expected, (
        f"once the pathless part is gone, an explicit '/' part should take the root; got {parts!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
