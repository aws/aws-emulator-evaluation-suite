"""put-method-members-read-back-by-get-method-and-get-resource."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-method-members-read-back-by-get-method-and-get-resource"
GROUP = "method-definition"
SERVICES = ["apigateway"]

_SCOPES = ["orders/submit", "orders/audit"]
_PARAMS = {"method.request.header.x-correlation-id": True, "method.request.querystring.dryrun": False}
_OPERATION = "SubmitOrder"
_MODEL = "OrderInput"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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


def _member_diffs(source: str, got: dict, want: dict) -> list:
    """Each member of ``want`` that ``got`` carries with a different value, as readable text."""
    diffs = []
    for member, value in want.items():
        seen = got.get(member)
        if member == "authorizationScopes" and isinstance(seen, list):
            seen = sorted(seen)
            value = sorted(value)
        if seen != value:
            diffs.append(f"{source} {member}={seen!r}, expected {value!r}")
    return diffs


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every member PutMethod sets (authorizer, scopes, API key, operation name, parameters,
    models and validator) comes back unchanged from GetMethod and from GetResource's embedded methods.
    """
    apigw = ctx.client("apigateway")
    idp = ctx.client("cognito-idp")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pmread-pool-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]
    ctx.on_cleanup(_teardown(lambda pid=pool["Id"]: idp.delete_user_pool(UserPoolId=pid),
                             "ResourceNotFoundException"))

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-pmread-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_drop_api(apigw, api_id))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi returned the id {api_id!r}"

    authorizer_id = apigw.create_authorizer(
        restApiId=api_id,
        name="orders-pool",
        type="COGNITO_USER_POOLS",
        providerARNs=[pool["Arn"]],
        identitySource="method.request.header.Authorization",
    )["id"]
    assert re.fullmatch(r"[a-z0-9]{6}", authorizer_id), (
        f"CreateAuthorizer returned the id {authorizer_id!r}"
    )
    apigw.create_model(
        restApiId=api_id,
        name=_MODEL,
        contentType="application/json",
        schema=json.dumps({"type": "object", "required": ["sku"],
                           "properties": {"sku": {"type": "string"}}}),
    )
    validator_id = apigw.create_request_validator(
        restApiId=api_id, name="params-and-body",
        validateRequestBody=True, validateRequestParameters=True,
    )["id"]
    assert re.fullmatch(r"[a-z0-9]{6}", validator_id), (
        f"CreateRequestValidator returned the id {validator_id!r}"
    )
    root_id = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    resource_id = apigw.create_resource(restApiId=api_id, parentId=root_id, pathPart="orders")["id"]
    assert re.fullmatch(r"[a-z0-9]{6}", resource_id), f"CreateResource returned the id {resource_id!r}"

    want = {
        "httpMethod": "POST",
        "authorizationType": "COGNITO_USER_POOLS",
        "authorizerId": authorizer_id,
        "authorizationScopes": list(_SCOPES),
        "apiKeyRequired": True,
        "operationName": _OPERATION,
        "requestParameters": dict(_PARAMS),
        "requestModels": {"application/json": _MODEL},
        "requestValidatorId": validator_id,
    }
    put = apigw.put_method(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod="POST",
        authorizationType="COGNITO_USER_POOLS",
        authorizerId=authorizer_id,
        authorizationScopes=list(_SCOPES),
        apiKeyRequired=True,
        operationName=_OPERATION,
        requestParameters=dict(_PARAMS),
        requestModels={"application/json": _MODEL},
        requestValidatorId=validator_id,
    )
    put_diffs = _member_diffs("PutMethod", put, want)
    assert not put_diffs, f"the PutMethod response differs from the request: {put_diffs}"

    got = apigw.get_method(restApiId=api_id, resourceId=resource_id, httpMethod="POST")
    get_diffs = _member_diffs("GetMethod", got, want)
    assert not get_diffs, f"GetMethod does not return what PutMethod set: {get_diffs}"
    scopes = got["authorizationScopes"]
    assert len(scopes) == len(set(scopes)) == len(_SCOPES), (
        f"GetMethod lists the scopes {scopes!r}; expected each of {_SCOPES!r} once"
    )

    resource = apigw.get_resource(restApiId=api_id, resourceId=resource_id, embed=["methods"])
    methods = resource.get("resourceMethods") or {}
    assert sorted(methods) == ["POST"], (
        f"GetResource embeds methods {sorted(methods)!r} on /orders; expected only POST"
    )
    embed_diffs = _member_diffs("GetResource", methods["POST"], want)
    assert not embed_diffs, f"the embedded POST method differs from what PutMethod set: {embed_diffs}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
