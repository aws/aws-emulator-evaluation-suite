"""portal-cognito-user-pool-domain-with-a-scheme-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "portal-cognito-user-pool-domain-with-a-scheme-rejected"
GROUP = "portals"
SERVICES = ["apigatewayv2", "cognito-idp"]

_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}
_THEME = {"CustomColors": {
    "AccentColor": "#305070", "BackgroundColor": "#f4f4f4", "ErrorValidationColor": "#bb0000",
    "HeaderColor": "#151515", "NavigationColor": "#454545", "TextColor": "#252525"}}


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


def _refusal(v2, fn):
    """(code, message) of the ClientError ``fn`` raises; a success deletes the portal and fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    v2.delete_portal(PortalId=result["PortalId"])
    raise AssertionError("CreatePortal accepted a user pool domain written as a URL")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePortal refuses a Cognito user pool domain written with its https:// scheme, while the
    same domain name without the scheme is accepted and reads back as given.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-portals.html
    """
    idp = ctx.client("cognito-idp")
    v2 = ctx.client("apigatewayv2")
    pool = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-behav-portaldom-"),
                                UserPoolTags=_TAGS)["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    prefix = ctx.unique_name("sim2real-portaldom-").lower()
    idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id),
                             "ResourceNotFoundException", "InvalidParameterException"))
    pool_domain = f"{prefix}.auth.{ctx.region}.amazoncognito.com"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="portal", GenerateSecret=False,
        AllowedOAuthFlows=["code"], AllowedOAuthScopes=["openid"],
        AllowedOAuthFlowsUserPoolClient=True, SupportedIdentityProviders=["COGNITO"],
        CallbackURLs=["https://portal.example.com"],
    )["UserPoolClient"]["ClientId"]

    def create(domain: str):
        return v2.create_portal(
            Authorization={"CognitoConfig": {"AppClientId": client_id, "UserPoolArn": pool["Arn"],
                                             "UserPoolDomain": domain}},
            EndpointConfiguration={"None": {}},
            PortalContent={"DisplayName": ctx.unique_name("sim2real-behav-portaldom-"),
                           "Theme": _THEME},
            Tags=_TAGS,
        )

    got = _refusal(v2, lambda: create(f"https://{pool_domain}"))
    want = ("BadRequestException", "Invalid Cognito user pool domain, do not include http(s)://")
    assert got == want, f"CreatePortal with a scheme in the domain answered {got!r}, expected {want!r}"

    portal_id = create(pool_domain)["PortalId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_portal(PortalId=portal_id), "NotFoundException"))
    stored = v2.get_portal(PortalId=portal_id)["Authorization"]["CognitoConfig"]
    assert stored == {"AppClientId": client_id, "UserPoolArn": pool["Arn"],
                      "UserPoolDomain": pool_domain}, f"stored CognitoConfig {stored!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
