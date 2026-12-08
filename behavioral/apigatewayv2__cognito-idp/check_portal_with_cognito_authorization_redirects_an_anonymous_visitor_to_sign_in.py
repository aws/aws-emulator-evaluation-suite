"""portal-with-cognito-authorization-redirects-an-anonymous-visitor-to-sign-in."""
from __future__ import annotations

import base64
import html
import json
import time
import urllib.parse

import requests

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "portal-with-cognito-authorization-redirects-an-anonymous-visitor-to-sign-in"
GROUP = "portals"
SERVICES = ["apigatewayv2", "cognito-idp"]

_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}
_THEME = {"CustomColors": {
    "AccentColor": "#204060", "BackgroundColor": "#fafafa", "ErrorValidationColor": "#aa0000",
    "HeaderColor": "#101010", "NavigationColor": "#404040", "TextColor": "#202020"}}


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


def _wait(probe, done, *, timeout_s: float, what: str, interval_s: float = 10.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {timeout_s}s, last {last!r}")
        time.sleep(interval_s)


def _remove_portal(v2, portal_id: str) -> None:
    """Disable a published portal, wait for it to settle, then delete it."""
    state = v2.get_portal(PortalId=portal_id)["PublishStatus"]
    if state in ("PUBLISHED", "PUBLISH_IN_PROGRESS", "PUBLISH_FAILED"):
        _wait(lambda: v2.get_portal(PortalId=portal_id)["PublishStatus"],
              lambda s: s != "PUBLISH_IN_PROGRESS", timeout_s=900, what="publish settles")
        v2.disable_portal(PortalId=portal_id)
        _wait(lambda: v2.get_portal(PortalId=portal_id)["PublishStatus"],
              lambda s: s in ("DISABLED", "DISABLE_FAILED"), timeout_s=900, what="portal disabled")
    v2.delete_portal(PortalId=portal_id)


def _first_hop(ctx, url: str):
    """(status, Location) of one GET, redirects not followed."""
    try:
        resp = requests.get(url, allow_redirects=False, timeout=20, verify=ctx.http_verify)
    except requests.RequestException as exc:
        # The new portal host may not resolve or accept TLS until it is serving.
        return None, repr(exc)
    return resp.status_code, resp.headers.get("Location")


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A published portal whose authorization is a Cognito user pool answers an anonymous GET with a
    redirect to the pool domain's /authorize for its app client, with the portal URL as redirect_uri.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-portals.html
    """
    idp = ctx.client("cognito-idp")
    v2 = ctx.client("apigatewayv2")
    pool = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-behav-portalauth-"),
                                UserPoolTags=_TAGS)["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    prefix = ctx.unique_name("sim2real-portal-").lower()
    idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id),
                             "ResourceNotFoundException", "InvalidParameterException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="portal", GenerateSecret=False,
        AllowedOAuthFlows=["code"], AllowedOAuthScopes=["openid"],
        AllowedOAuthFlowsUserPoolClient=True, SupportedIdentityProviders=["COGNITO"],
        CallbackURLs=["https://portal.example.com"],
    )["UserPoolClient"]["ClientId"]
    pool_domain = f"{prefix}.auth.{ctx.region}.amazoncognito.com"

    product = v2.create_portal_product(DisplayName=ctx.unique_name("sim2real-behav-portalauth-"),
                                       Tags=_TAGS)
    product_id = product["PortalProductId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_portal_product(PortalProductId=product_id),
                             "NotFoundException"))
    page_id = v2.create_product_page(
        PortalProductId=product_id,
        DisplayContent={"Title": "Getting started", "Body": "Sign in to read the guides."},
    )["ProductPageId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_product_page(PortalProductId=product_id,
                                                            ProductPageId=page_id),
                             "NotFoundException"))
    portal = v2.create_portal(
        Authorization={"CognitoConfig": {"AppClientId": client_id, "UserPoolArn": pool["Arn"],
                                         "UserPoolDomain": pool_domain}},
        EndpointConfiguration={"None": {}},
        PortalContent={"DisplayName": ctx.unique_name("sim2real-behav-portalauth-"), "Theme": _THEME},
        IncludedPortalProductArns=[product["PortalProductArn"]],
        Tags=_TAGS,
    )
    portal_id = portal["PortalId"]
    ctx.on_cleanup(_teardown(lambda: _remove_portal(v2, portal_id), "NotFoundException"))
    host = portal["EndpointConfiguration"]["PortalDefaultDomainName"]
    portal_url = f"https://{host}"  # tls: the https callback URL is graded in the redirect
    idp.update_user_pool_client(
        UserPoolId=pool_id, ClientId=client_id, ClientName="portal",
        AllowedOAuthFlows=["code"], AllowedOAuthScopes=["openid"],
        AllowedOAuthFlowsUserPoolClient=True, SupportedIdentityProviders=["COGNITO"],
        CallbackURLs=[portal_url],
    )
    stored = v2.get_portal(PortalId=portal_id)["Authorization"]["CognitoConfig"]
    assert stored == {"AppClientId": client_id, "UserPoolArn": pool["Arn"],
                      "UserPoolDomain": pool_domain}, f"stored CognitoConfig {stored!r}"

    v2.publish_portal(PortalId=portal_id)
    state = _wait(lambda: v2.get_portal(PortalId=portal_id)["PublishStatus"],
                  lambda s: s != "PUBLISH_IN_PROGRESS", timeout_s=900, what="portal publish")
    assert state == "PUBLISHED", f"the portal publish ended {state!r}"

    url = ctx.endpoint_url(host)
    status, location = _wait(lambda: _first_hop(ctx, url), lambda r: r[0] in (302, 200),
                             timeout_s=600, what="the published portal answering")
    assert status == 302, f"an anonymous GET of the portal answered {status!r} (Location {location!r})"
    target = urllib.parse.urlsplit(location or "")
    # The sign-in host is the pool's own domain prefix; the rest of the host is the environment's.
    got_hop = (target.scheme, target.netloc.split(".", 1)[0], target.path)
    assert got_hop == ("https", prefix, "/authorize"), f"the redirect went to {location!r}"
    params = {k: v[0] for k, v in urllib.parse.parse_qs(html.unescape(target.query)).items()}
    assert sorted(params) == ["client_id", "redirect_uri", "response_type", "state"], (
        f"the redirect's query {target.query!r}"
    )
    got = (params["client_id"], params["response_type"], params["redirect_uri"])
    assert got == (client_id, "code", portal_url), f"the redirect's query {target.query!r}"
    state = json.loads(base64.urlsafe_b64decode(params["state"] + "=" * (-len(params["state"]) % 4)))
    assert state.get("redirect_uri") == portal_url, f"the redirect's state decodes to {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
