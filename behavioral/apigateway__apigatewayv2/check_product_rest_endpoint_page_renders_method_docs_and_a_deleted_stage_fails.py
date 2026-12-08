"""product-rest-endpoint-page-renders-method-docs-and-a-deleted-stage-fails."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "product-rest-endpoint-page-renders-method-docs-and-a-deleted-stage-fails"
GROUP = "portals"
SERVICES = ["apigateway", "apigatewayv2"]

_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}
_SUMMARY = "List the pets in the shelter"


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError("CreateProductRestEndpointPage for a deleted stage succeeded")


def _settled(read, *, timeout_s: float = 180.0):
    """Poll a page until it leaves IN_PROGRESS; return the last read."""
    deadline = time.monotonic() + timeout_s
    while True:
        page = read()
        if page.get("Status") != "IN_PROGRESS":
            return page
        if time.monotonic() > deadline:
            raise AssertionError(f"the page stayed IN_PROGRESS for {timeout_s}s: {page!r}")
        time.sleep(2)


def _rest_api(ctx, v1) -> str:
    """A REST API with a documented MOCK GET /pets, deployed to stages live and doomed."""
    api_id = v1.create_rest_api(name=ctx.unique_name("sim2real-behav-pagedocs-"),
                                endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAGS)["id"]
    ctx.on_cleanup(_teardown(lambda: v1.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = v1.get_resources(restApiId=api_id)["items"][0]["id"]
    pets = v1.create_resource(restApiId=api_id, parentId=root, pathPart="pets")["id"]
    v1.put_method(restApiId=api_id, resourceId=pets, httpMethod="GET", authorizationType="NONE")
    v1.put_integration(restApiId=api_id, resourceId=pets, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    v1.put_method_response(restApiId=api_id, resourceId=pets, httpMethod="GET", statusCode="200")
    v1.put_integration_response(restApiId=api_id, resourceId=pets, httpMethod="GET",
                                statusCode="200", responseTemplates={"application/json": "[]"})
    v1.create_documentation_part(
        restApiId=api_id, location={"type": "METHOD", "path": "/pets", "method": "GET"},
        properties=json.dumps({"summary": _SUMMARY}))
    for stage in ("live", "doomed"):
        v1.create_deployment(restApiId=api_id, stageName=stage)
    # The page renders the documentation version published to the stage it names.
    v1.create_documentation_version(restApiId=api_id, documentationVersion="1", stageName="live")
    return api_id


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A product REST endpoint page for a live stage renders the method's published documentation;
    a page for a deleted stage is refused at create, and succeeds once the stage is re-created.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-portals.html
    """
    v1 = ctx.client("apigateway")
    v2 = ctx.client("apigatewayv2")
    api_id = _rest_api(ctx, v1)

    def product_for(stage: str) -> str:
        # Each create gets its own product: a product that already took one create is refused a
        # second one as over its page limit.
        product = v2.create_portal_product(
            DisplayName=ctx.unique_name(f"sim2real-behav-pagedocs-{stage}-"), Tags=_TAGS
        )["PortalProductId"]
        ctx.on_cleanup(_teardown(lambda: v2.delete_portal_product(PortalProductId=product),
                                 "NotFoundException"))
        return product

    def page_for(stage: str, product: str) -> tuple:
        page = v2.create_product_rest_endpoint_page(
            PortalProductId=product,
            RestEndpointIdentifier={"IdentifierParts": {
                "RestApiId": api_id, "Stage": stage, "Method": "GET", "Path": "/pets"}},
        )["ProductRestEndpointPageId"]
        ctx.on_cleanup(_teardown(lambda: v2.delete_product_rest_endpoint_page(
            PortalProductId=product, ProductRestEndpointPageId=page), "NotFoundException"))
        return product, page

    def read(ref: tuple) -> dict:
        return v2.get_product_rest_endpoint_page(PortalProductId=ref[0],
                                                 ProductRestEndpointPageId=ref[1],
                                                 IncludeRawDisplayContent="TRUE")

    live_ref = page_for("live", product_for("live"))
    live = _settled(lambda: read(live_ref))
    assert (live["Status"], live.get("StatusException")) == ("AVAILABLE", None), (
        f"the live-stage page settled as {live.get('Status')!r} {live.get('StatusException')!r}"
    )
    shown = live.get("DisplayContent")
    want_shown = {"Body": f"{_SUMMARY}\n\n### Responses\n\n#### 200\n\n",
                  "Endpoint": ctx.rest_api_url(api_id, "live"), "OperationName": "GET - /pets"}
    assert shown == want_shown, f"the live-stage page displays {shown!r}, expected {want_shown!r}"
    raw = json.loads(live["RawDisplayContent"])
    method_doc = raw.get("methodDocPartConfig") or {}
    assert (raw.get("path"), raw.get("httpMethod"), json.loads(method_doc.get("properties") or "{}")) == (
        "/pets", "GET", {"summary": _SUMMARY}), f"the page's raw content {raw!r}"

    v1.delete_stage(restApiId=api_id, stageName="doomed")
    doomed_product = product_for("doomed")
    got = _refusal(lambda: page_for("doomed", doomed_product))
    want = ("BadRequestException", "Invalid restEndpointIdentifier stage or restApiId")
    assert got == want, f"a page for the deleted stage answered {got!r}, expected {want!r}"
    pages = v2.list_product_rest_endpoint_pages(PortalProductId=doomed_product)["Items"]
    assert pages == [], f"the refused page was stored anyway: {pages!r}"

    v1.create_deployment(restApiId=api_id, stageName="doomed")
    restored_ref = page_for("doomed", product_for("restored"))
    restored = _settled(lambda: read(restored_ref))
    assert restored["Status"] == "AVAILABLE", (
        f"the page for the re-created stage settled as {restored['Status']!r}"
    )
    again = read(live_ref)
    assert again["Status"] == "AVAILABLE", f"the live page moved to {again['Status']!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
