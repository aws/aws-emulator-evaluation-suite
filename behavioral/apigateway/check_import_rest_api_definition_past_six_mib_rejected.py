"""import-rest-api-definition-past-six-mib-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-rest-api-definition-past-six-mib-rejected"
GROUP = "import-limits"
SERVICES = ["apigateway"]

LIMIT_BYTES = 6 * 1024 * 1024
OVERSIZE_MESSAGE = "Body length exceeds maximum import size."


def _expect_refusal(ctx, ag, fn):
    """(code, message) ``fn`` is refused with; an import that goes through is deleted and fails."""
    try:
        imported = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(_delete_api(ag, imported["id"]))
    raise AssertionError(
        f"an import past the size limit created API {imported.get('id')!r} named "
        f"{imported.get('name')!r}"
    )


def _delete_api(ag, api_id: str):
    def undo() -> None:
        try:
            ag.delete_rest_api(restApiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _document(title: str, size: int) -> bytes:
    """A Swagger 2.0 definition with a MOCK POST on /items, trailing-space padded to ``size``."""
    spec = {
        "swagger": "2.0",
        "info": {"title": title, "version": "2"},
        "paths": {
            "/items": {
                "post": {
                    "produces": ["application/json"],
                    "responses": {"201": {"description": "created"}},
                    "x-amazon-apigateway-integration": {
                        "type": "mock",
                        "requestTemplates": {"application/json": '{"statusCode": 201}'},
                        "responses": {"default": {"statusCode": "201"}},
                    },
                }
            }
        },
    }
    raw = json.dumps(spec)
    return (raw + " " * (size - len(raw))).encode("ascii")


def _names(ag) -> set:
    return {
        api["name"]
        for page in ag.get_paginator("get_rest_apis").paginate()
        for api in page["items"]
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportRestApi builds an API from a 6 MiB definition and refuses one a byte longer,
    creating no API for the refused document.
    """
    ag = ctx.client("apigateway")
    stem = ctx.unique_name("sim2real-importdef-")
    within = f"{stem}-within"
    beyond = f"{stem}-beyond"

    imported = ag.import_rest_api(
        parameters={"endpointConfigurationTypes": "REGIONAL"},
        body=_document(within, LIMIT_BYTES),
    )
    api_id = imported["id"]
    ctx.on_cleanup(_delete_api(ag, api_id))
    ag.tag_resource(
        resourceArn=f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}",
        tags={"sim2real": CHECK},
    )

    described = ag.get_rest_api(restApiId=api_id)
    assert described["name"] == within, (
        f"the 6 MiB import produced an API named {described['name']!r}, expected {within!r}"
    )
    assert described["endpointConfiguration"]["types"] == ["REGIONAL"], (
        f"endpoint types were {described['endpointConfiguration']['types']!r}"
    )
    items = ag.get_resource(
        restApiId=api_id,
        resourceId=next(
            r["id"]
            for page in ag.get_paginator("get_resources").paginate(restApiId=api_id)
            for r in page["items"]
            if r["path"] == "/items"
        ),
    )
    assert set(items.get("resourceMethods", {})) == {"POST"}, (
        f"/items carries methods {sorted(items.get('resourceMethods', {}))!r}, expected POST"
    )

    got = _expect_refusal(
        ctx,
        ag,
        lambda: ag.import_rest_api(
            parameters={"endpointConfigurationTypes": "REGIONAL"},
            body=_document(beyond, LIMIT_BYTES + 1),
        )
    )
    assert got == ("BadRequestException", OVERSIZE_MESSAGE), (
        f"an import one byte past 6 MiB answered {got!r}, expected "
        f"('BadRequestException', {OVERSIZE_MESSAGE!r})"
    )

    names = _names(ag)
    assert within in names, f"the accepted import {within!r} is missing from GetRestApis"
    assert beyond not in names, f"the refused import still left an API named {beyond!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
