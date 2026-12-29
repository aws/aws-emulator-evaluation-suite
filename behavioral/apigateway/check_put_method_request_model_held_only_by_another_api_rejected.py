"""put-method-request-model-held-only-by-another-api-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-method-request-model-held-only-by-another-api-rejected"
GROUP = "method-definition"
SERVICES = ["apigateway"]

_MODEL = "ShipmentRequest"
_SCHEMA = json.dumps({"type": "object", "properties": {"carrier": {"type": "string"}}})


def _drop_api(apigw, api_id: str):
    """Delete a REST API, backing off while DeleteRestApi is paced for the account."""

    def run_undo() -> None:
        pause = 2.0
        attempt = 0
        while True:
            attempt += 1
            try:
                apigw.delete_rest_api(restApiId=api_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    return
                if code != "TooManyRequestsException" or attempt >= 8:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _new_api(ctx, apigw, label: str) -> tuple:
    """A tagged REST API with a /shipments resource, its cleanup registered: (api id, resource id)."""
    api_id = apigw.create_rest_api(
        name=ctx.unique_name(f"sim2real-pmmodel-{label}-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_drop_api(apigw, api_id))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi returned the id {api_id!r}"
    root_id = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    resource_id = apigw.create_resource(restApiId=api_id, parentId=root_id, pathPart="shipments")["id"]
    assert re.fullmatch(r"[a-z0-9]{6}", resource_id), f"CreateResource returned the id {resource_id!r}"
    return api_id, resource_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """requestModels names a model of the method's own REST API: a name only another API defines is
    refused with BadRequestException and no method, and the same call succeeds once the API defines it.
    """
    apigw = ctx.client("apigateway")
    holder_id, _ = _new_api(ctx, apigw, "holder")
    api_id, resource_id = _new_api(ctx, apigw, "user")
    assert api_id != holder_id, "two CreateRestApi calls returned the same id"

    apigw.create_model(restApiId=holder_id, name=_MODEL, contentType="application/json", schema=_SCHEMA)

    def put():
        return apigw.put_method(
            restApiId=api_id, resourceId=resource_id, httpMethod="POST",
            authorizationType="NONE", requestModels={"application/json": _MODEL},
        )

    got = _refusal(put)
    assert got == ("BadRequestException", f"Invalid model identifier specified: {_MODEL}"), (
        f"PutMethod naming a model only another REST API defines returned {got!r}"
    )
    absent = _refusal(lambda: apigw.get_method(
        restApiId=api_id, resourceId=resource_id, httpMethod="POST"
    ))
    assert absent == ("NotFoundException", "Invalid Method identifier specified"), (
        f"after the refused PutMethod, GetMethod returned {absent!r}"
    )

    apigw.create_model(restApiId=api_id, name=_MODEL, contentType="application/json", schema=_SCHEMA)
    put()
    stored = apigw.get_method(restApiId=api_id, resourceId=resource_id, httpMethod="POST")
    assert stored.get("requestModels") == {"application/json": _MODEL}, (
        f"once the API defines {_MODEL!r}, GetMethod reads requestModels {stored.get('requestModels')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
