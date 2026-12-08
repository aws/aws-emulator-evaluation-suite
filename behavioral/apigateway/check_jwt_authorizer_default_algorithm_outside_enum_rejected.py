"""jwt-authorizer-default-algorithm-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jwt-authorizer-default-algorithm-outside-enum-rejected"
GROUP = "jwt-authorizers"
SERVICES = ["apigateway"]


def _code_and_message(fn):
    """The error ``fn()`` is refused with, as (code, message); a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _undo(delete, *gone_codes):
    def call():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A JWT authorizer whose default algorithms list a symmetric HS256 beside RS256 is refused at
    that list member and creates nothing; RS256 beside ES256 is accepted and read back in order.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-jwt-authorizer-create.html
    """
    apigw = ctx.client("apigateway")
    cognito = ctx.client("cognito-idp")

    pool_id = cognito.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-jwtalg-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _undo(lambda: cognito.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    # The pool's documented OIDC issuer, whose discovery document API Gateway reads on create.
    issuer = f"https://cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"

    rest_api = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-behav-jwtalg-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(
        _undo(lambda: apigw.delete_rest_api(restApiId=rest_api), "NotFoundException")
    )

    def create(name, algorithms):
        return apigw.create_authorizer(
            restApiId=rest_api,
            name=name,
            type="JWT",
            identitySource="method.request.header.Authorization",
            jwtConfiguration={
                "issuers": [{"issuer": issuer, "audiences": ["inventory-app"]}],
                "defaultAlgorithms": algorithms,
            },
        )

    refused = _code_and_message(
        lambda: create(ctx.unique_name("sim2real-jwtalg-hs-"), ["RS256", "HS256"])
    )
    assert refused == (
        "ValidationException",
        "1 validation error detected: Value '[RS256, HS256]' at 'createAuthorizerInput."
        "jwtConfiguration.defaultAlgorithms' failed to satisfy constraint: Member must satisfy "
        "constraint: [Member must satisfy enum value set: [ES384, ES256, ES512, RS384, RS256, "
        "RS512]]",
    ), f"refusal was {refused!r}"

    leftover = [a["name"] for a in apigw.get_authorizers(restApiId=rest_api).get("items", [])]
    assert leftover == [], f"the refused create stored authorizers {leftover!r}"

    kept_name = ctx.unique_name("sim2real-jwtalg-es-")
    auth_id = create(kept_name, ["RS256", "ES256"])["id"]

    stored = apigw.get_authorizer(restApiId=rest_api, authorizerId=auth_id)
    algorithms = stored["jwtConfiguration"]["defaultAlgorithms"]
    assert algorithms == ["RS256", "ES256"], f"stored default algorithms were {algorithms!r}"
    jwks = stored["jwtConfiguration"]["issuers"][0].get("jwksUri")
    assert jwks == f"{issuer}/.well-known/jwks.json", f"the resolved key set was {jwks!r}"

    listed = sorted(a["id"] for a in apigw.get_authorizers(restApiId=rest_api)["items"])
    assert listed == [auth_id], f"authorizer ids on the API were {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
