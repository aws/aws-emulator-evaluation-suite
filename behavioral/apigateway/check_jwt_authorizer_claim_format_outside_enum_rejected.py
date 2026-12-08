"""jwt-authorizer-claim-format-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jwt-authorizer-claim-format-outside-enum-rejected"
GROUP = "jwt-authorizers"
SERVICES = ["apigateway"]

_AUDIENCE = "orders-client"


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {result!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _jwt_config(issuer, claim_format):
    return {
        "issuers": [
            {
                "issuer": issuer,
                "audiences": [_AUDIENCE],
                "additionalClaims": [
                    {
                        "claimName": "department",
                        "format": claim_format,
                        "required": True,
                        "expectedValues": ["eng"],
                    }
                ],
            }
        ],
        "defaultAlgorithms": ["RS256"],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A JWT authorizer whose claim rule names a format other than SINGLE_STRING is refused and
    nothing is stored; the same rule with SINGLE_STRING creates an authorizer that resolves the
    issuer's key set.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-jwt-authorizer-create.html
    """
    ag = ctx.client("apigateway")
    idp = ctx.client("cognito-idp")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-jwtfmt-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    # The issuer is the pool's documented OIDC issuer; API Gateway reads its discovery document.
    issuer = f"https://cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-jwtfmt-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(
        _teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException")
    )

    refused_name = ctx.unique_name("sim2real-jwtfmt-bad-")
    got = _refusal(
        lambda: ag.create_authorizer(
            restApiId=api_id,
            name=refused_name,
            type="JWT",
            identitySource="method.request.header.Authorization",
            jwtConfiguration=_jwt_config(issuer, "STRING_ARRAY"),
        )
    )
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'STRING_ARRAY' at 'createAuthorizerInput."
        "jwtConfiguration.issuers.1.member.additionalClaims.1.member.format' failed to satisfy "
        "constraint: Member must satisfy enum value set: [SINGLE_STRING]",
    ), f"refusal was {got!r}"

    names = [a["name"] for a in ag.get_authorizers(restApiId=api_id).get("items", [])]
    assert names == [], f"the refused request left authorizers {names!r}"

    accepted_name = ctx.unique_name("sim2real-jwtfmt-ok-")
    created = ag.create_authorizer(
        restApiId=api_id,
        name=accepted_name,
        type="JWT",
        identitySource="method.request.header.Authorization",
        jwtConfiguration=_jwt_config(issuer, "SINGLE_STRING"),
    )
    auth_id = created["id"]

    read = ag.get_authorizer(restApiId=api_id, authorizerId=auth_id)
    assert read["type"] == "JWT", f"stored authorizer type was {read['type']!r}"
    issuers = read["jwtConfiguration"]["issuers"]
    assert [i["issuer"] for i in issuers] == [issuer], f"stored issuers were {issuers!r}"
    claims = issuers[0]["additionalClaims"]
    assert claims == [
        {"claimName": "department", "format": "SINGLE_STRING", "required": True,
         "expectedValues": ["eng"]}
    ], f"stored claim rules were {claims!r}"
    assert issuers[0]["jwksUri"] == f"{issuer}/.well-known/jwks.json", (
        f"the key set location read from the issuer was {issuers[0].get('jwksUri')!r}"
    )

    names = sorted(a["name"] for a in ag.get_authorizers(restApiId=api_id)["items"])
    assert names == [accepted_name], f"authorizers on the API were {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
