"""put-method-authorizer-of-another-rest-api-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-method-authorizer-of-another-rest-api-rejected"
GROUP = "method-definition"
SERVICES = ["apigateway"]

_REFUSAL = (
    "Invalid authorizer ID specified. Setting the authorization type to CUSTOM or "
    "COGNITO_USER_POOLS requires a valid authorizer."
)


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


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _orders_resource(apigw, api_id: str) -> str:
    """Create /orders under the API's root and return its id, checked for the child-resource form."""
    root_id = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    resource_id = apigw.create_resource(restApiId=api_id, parentId=root_id, pathPart="orders")["id"]
    assert re.fullmatch(r"[a-z0-9]{6}", resource_id), f"CreateResource returned the id {resource_id!r}"
    return resource_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An authorizer id is scoped to its REST API: PutMethod naming another API's Cognito authorizer
    fails with BadRequestException and creates no method, while the owning API accepts that id.
    """
    apigw = ctx.client("apigateway")
    idp = ctx.client("cognito-idp")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pmauth-pool-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]
    ctx.on_cleanup(_teardown(lambda pid=pool["Id"]: idp.delete_user_pool(UserPoolId=pid),
                             "ResourceNotFoundException"))

    owner_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-pmauth-owner-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_drop_api(apigw, owner_id))
    assert re.fullmatch(r"[a-z0-9]{10}", owner_id), f"CreateRestApi returned the id {owner_id!r}"
    other_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-pmauth-other-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_drop_api(apigw, other_id))
    assert re.fullmatch(r"[a-z0-9]{10}", other_id), f"CreateRestApi returned the id {other_id!r}"
    assert other_id != owner_id, "two CreateRestApi calls returned the same id"

    authorizer_id = apigw.create_authorizer(
        restApiId=owner_id,
        name="orders-pool",
        type="COGNITO_USER_POOLS",
        providerARNs=[pool["Arn"]],
        identitySource="method.request.header.Authorization",
    )["id"]
    assert re.fullmatch(r"[a-z0-9]{6}", authorizer_id), (
        f"CreateAuthorizer returned the id {authorizer_id!r}"
    )
    owner_resource = _orders_resource(apigw, owner_id)
    other_resource = _orders_resource(apigw, other_id)

    got = _refusal(lambda: apigw.put_method(
        restApiId=other_id, resourceId=other_resource, httpMethod="POST",
        authorizationType="COGNITO_USER_POOLS", authorizerId=authorizer_id,
    ))
    assert got == ("BadRequestException", _REFUSAL), (
        f"PutMethod naming another REST API's authorizer returned {got!r}"
    )
    absent = _refusal(lambda: apigw.get_method(
        restApiId=other_id, resourceId=other_resource, httpMethod="POST"
    ))
    assert absent == ("NotFoundException", "Invalid Method identifier specified"), (
        f"after the refused PutMethod, GetMethod on that API returned {absent!r}"
    )
    other_listing = apigw.get_authorizers(restApiId=other_id).get("items", [])
    assert other_listing == [], (
        f"the API that holds no authorizer lists {len(other_listing)} authorizer(s)"
    )

    apigw.put_method(
        restApiId=owner_id, resourceId=owner_resource, httpMethod="POST",
        authorizationType="COGNITO_USER_POOLS", authorizerId=authorizer_id,
    )
    bound = apigw.get_method(restApiId=owner_id, resourceId=owner_resource, httpMethod="POST")
    assert (bound.get("authorizationType"), bound.get("authorizerId")) == (
        "COGNITO_USER_POOLS", authorizer_id
    ), (
        f"the owning API's method reads back authorization "
        f"{(bound.get('authorizationType'), bound.get('authorizerId'))!r}; expected "
        f"{('COGNITO_USER_POOLS', authorizer_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
