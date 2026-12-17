"""update-api-credentials-arn-replaces-quick-create-integration-role."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-api-credentials-arn-replaces-quick-create-integration-role"
GROUP = "quick-create"
SERVICES = ["apigatewayv2"]

_ASSUMED_BY_API_GATEWAY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx, iam, prefix: str) -> str:
    """An empty role API Gateway may assume; its ARN."""
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_ASSUMED_BY_API_GATEWAY,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _only_integration(agw, api_id: str) -> dict:
    items = agw.get_integrations(ApiId=api_id)["Items"]
    assert len(items) == 1, f"a quick-created API should hold one integration, found {len(items)}"
    return items[0]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateApi with a new CredentialsArn swaps the role on the quick-created integration in place,
    keeping its id, URI, route and stage; a later update that omits CredentialsArn keeps the new role.
    """
    agw = ctx.client("apigatewayv2")
    iam = ctx.client("iam")
    first_role = _make_role(ctx, iam, "sim2real-agw2-cred-first-")
    second_role = _make_role(ctx, iam, "sim2real-agw2-cred-second-")

    backend = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-cred-backend-"),
        ProtocolType="HTTP",
        DisableExecuteApiEndpoint=True,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda i=backend["ApiId"]: agw.delete_api(ApiId=i), "NotFoundException"))
    target = backend["ApiEndpoint"] + "/orders"

    api_id = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-cred-front-"),
        ProtocolType="HTTP",
        Target=target,
        CredentialsArn=first_role,
        DisableExecuteApiEndpoint=True,
        Tags={"sim2real": CHECK},
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))

    before = _only_integration(agw, api_id)
    assert before.get("CredentialsArn") == first_role, (
        f"quick create stored CredentialsArn {before.get('CredentialsArn')!r}, not the role it was given"
    )
    route_before = agw.get_routes(ApiId=api_id)["Items"]

    agw.update_api(ApiId=api_id, CredentialsArn=second_role)

    after = agw.get_integration(ApiId=api_id, IntegrationId=before["IntegrationId"])
    assert after.get("CredentialsArn") == second_role, (
        f"after UpdateApi the integration's CredentialsArn is {after.get('CredentialsArn')!r}, "
        "not the replacement role"
    )
    assert after["IntegrationUri"] == target, (
        f"replacing the credentials changed the integration URI to {after['IntegrationUri']!r}"
    )
    assert after["IntegrationType"] == "HTTP_PROXY", (
        f"replacing the credentials changed the integration type to {after['IntegrationType']!r}"
    )
    assert after.get("ApiGatewayManaged") is True, (
        f"the quick-created integration is no longer managed: {after.get('ApiGatewayManaged')!r}"
    )
    assert [i["IntegrationId"] for i in agw.get_integrations(ApiId=api_id)["Items"]] == [
        before["IntegrationId"]
    ], "replacing the credentials added or replaced an integration instead of updating it"

    route_after = agw.get_routes(ApiId=api_id)["Items"]
    assert [(r["RouteId"], r["RouteKey"], r["Target"]) for r in route_after] == [
        (r["RouteId"], r["RouteKey"], r["Target"]) for r in route_before
    ], f"the quick-created route changed: {route_before!r} became {route_after!r}"
    stages = [s["StageName"] for s in agw.get_stages(ApiId=api_id)["Items"]]
    assert stages == ["$default"], f"the quick-created stages became {stages!r}"

    agw.update_api(ApiId=api_id, Description="credentials untouched by this update")
    kept = agw.get_integration(ApiId=api_id, IntegrationId=before["IntegrationId"])
    assert kept.get("CredentialsArn") == second_role, (
        f"an UpdateApi without CredentialsArn reset the role to {kept.get('CredentialsArn')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
