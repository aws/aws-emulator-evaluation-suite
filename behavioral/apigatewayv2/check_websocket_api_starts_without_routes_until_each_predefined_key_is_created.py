"""websocket-api-starts-without-routes-until-each-predefined-key-is-created."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-api-starts-without-routes-until-each-predefined-key-is-created"
GROUP = "websocket-routes"
SERVICES = ["apigatewayv2"]

_PREDEFINED = ("$connect", "$disconnect", "$default")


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


def _refused(fn) -> tuple:
    """``(code, message)`` of the error ``fn()`` raises; a call that is accepted fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _route_keys(agw, api_id: str) -> list:
    """Every route key of the API, across GetRoutes pages, sorted."""
    keys, token = [], None
    while True:
        page = agw.get_routes(ApiId=api_id, **({"NextToken": token} if token else {}))
        keys.extend(r["RouteKey"] for r in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return sorted(keys)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new WebSocket API holds no routes and cannot be deployed; $connect, $disconnect and $default
    exist only once created, then it deploys, and a second route on a taken key is a ConflictException.
    """
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(Name=ctx.unique_name("sim2real-wsroutes-"), ProtocolType="WEBSOCKET",
                         RouteSelectionExpression="$request.body.action",
                         Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda a=api["ApiId"]: agw.delete_api(ApiId=a), "NotFoundException"))
    api_id = api["ApiId"]
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateApi returned ApiId {api_id!r}"

    assert _route_keys(agw, api_id) == [], (
        f"a new WebSocket API already lists routes {_route_keys(agw, api_id)!r}"
    )
    got = _refused(lambda: agw.create_deployment(ApiId=api_id))
    want = ("BadRequestException", "At least one route is required before deploying the Api.")
    assert got == want, f"deploying the API with no routes answered {got!r}, expected {want!r}"

    integ = agw.create_integration(ApiId=api_id, IntegrationType="MOCK",
                                   RequestTemplates={"$default": '{"statusCode": 200}'},
                                   TemplateSelectionExpression="\\$default")
    integration_id = integ["IntegrationId"]
    assert re.fullmatch(r"[a-z0-9]{7}", integration_id), (
        f"CreateIntegration returned IntegrationId {integration_id!r}"
    )
    target = f"integrations/{integration_id}"
    created = {}
    for key in _PREDEFINED:
        route = agw.create_route(ApiId=api_id, RouteKey=key, Target=target)
        assert re.fullmatch(r"[a-z0-9]{7}", route["RouteId"]), (
            f"CreateRoute {key!r} returned RouteId {route['RouteId']!r}"
        )
        created[key] = route["RouteId"]
        assert (route["RouteKey"], route.get("Target")) == (key, target), (
            f"CreateRoute {key!r} answered key {route['RouteKey']!r} target {route.get('Target')!r}"
        )
    assert _route_keys(agw, api_id) == sorted(_PREDEFINED), (
        f"after creating the three keys the API lists {_route_keys(agw, api_id)!r}"
    )
    assert len(set(created.values())) == 3, f"the three routes share ids: {created!r}"

    deployment_id = agw.create_deployment(ApiId=api_id)["DeploymentId"]
    assert re.fullmatch(r"[a-z0-9]{6}", deployment_id), (
        f"CreateDeployment returned DeploymentId {deployment_id!r}"
    )
    dep = agw.get_deployment(ApiId=api_id, DeploymentId=deployment_id)
    assert dep["DeploymentStatus"] == "DEPLOYED", (
        f"the deployment with routes reads {dep['DeploymentStatus']!r}"
    )

    for key in ("$default", "$connect"):
        got = _refused(lambda k=key: agw.create_route(ApiId=api_id, RouteKey=k, Target=target))
        want = ("ConflictException", f"Route with key {key} already exists for this API")
        assert got == want, f"a second {key!r} route answered {got!r}, expected {want!r}"
    keys = _route_keys(agw, api_id)
    assert keys == sorted(_PREDEFINED), f"the refused duplicates left the routes as {keys!r}"
    connect = agw.get_route(ApiId=api_id, RouteId=created["$connect"])
    assert connect["RouteKey"] == "$connect", f"the $connect route now reads {connect['RouteKey']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
