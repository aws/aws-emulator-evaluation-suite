"""websocket-create-api-ignores-quick-create-target-and-credentials."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-create-api-ignores-quick-create-target-and-credentials"
GROUP = "quick-create"
SERVICES = ["apigatewayv2"]

# Quick-create targets are configuration only: the WebSocket API gets no integration and the HTTP
# API's execute-api endpoint is disabled, so nothing is ever proxied to this address.
_TARGET = "https://example.com/inventory"
# The documented caller pass-through form, which names no role.
_PASS_THROUGH = "arn:aws:iam::*:user/*"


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


def _items(fn, **kw) -> list:
    """Every item of a NextToken-paged apigatewayv2 listing."""
    items, token = [], None
    while True:
        page = fn(**kw, **({"NextToken": token} if token else {}))
        items.extend(page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return items


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A WebSocket CreateApi validates the quick-create CredentialsArn as a role ARN, refusing the
    pass-through form, yet with Target it makes no integration, route or stage, as HTTP quick create does.
    """
    agw = ctx.client("apigatewayv2")
    labels = {"sim2real": CHECK}
    ws_args = {"ProtocolType": "WEBSOCKET", "RouteSelectionExpression": "$request.body.action",
               "Target": _TARGET, "Tags": labels}

    holder: dict = {}
    ctx.on_cleanup(_teardown(lambda: holder.get("id") and agw.delete_api(ApiId=holder["id"]),
                             "NotFoundException"))
    refused_name = ctx.unique_name("sim2real-wsqc-user-")

    def create_with_pass_through():
        answer = agw.create_api(Name=refused_name, CredentialsArn=_PASS_THROUGH, **ws_args)
        holder["id"] = answer["ApiId"]
        return answer

    got = _refused(create_with_pass_through)
    want = ("BadRequestException", "Invalid role ARN")
    assert got == want, f"WebSocket CreateApi with the pass-through CredentialsArn answered {got!r}"
    names = {a["Name"] for a in _items(agw.get_apis)}
    assert refused_name not in names, "the refused WebSocket CreateApi left an API with its name"

    # The legal neighbour: a role-form ARN passes validation. The API keeps no reference to it, as
    # the reads below show, so no role is ever assumed.
    role_form = f"arn:aws:iam::{ctx.account}:role/{ctx.unique_name('sim2real-wsqc-role-')}"
    ws = agw.create_api(Name=ctx.unique_name("sim2real-wsqc-"), CredentialsArn=role_form, **ws_args)
    ctx.on_cleanup(_teardown(lambda a=ws["ApiId"]: agw.delete_api(ApiId=a), "NotFoundException"))
    ws_id = ws["ApiId"]
    assert re.fullmatch(r"[a-z0-9]{10}", ws_id), f"CreateApi returned ApiId {ws_id!r}"
    assert ws["ProtocolType"] == "WEBSOCKET", f"the API has protocol {ws['ProtocolType']!r}"
    ws_made = {
        "integrations": _items(agw.get_integrations, ApiId=ws_id),
        "routes": _items(agw.get_routes, ApiId=ws_id),
        "stages": _items(agw.get_stages, ApiId=ws_id),
    }
    assert ws_made == {"integrations": [], "routes": [], "stages": []}, (
        f"the WebSocket CreateApi synthesized {ws_made!r}"
    )

    # The same Target on an HTTP API is quick create: one integration, a $default route and stage.
    http = agw.create_api(Name=ctx.unique_name("sim2real-httpqc-"), ProtocolType="HTTP",
                          Target=_TARGET, DisableExecuteApiEndpoint=True, Tags=labels)
    ctx.on_cleanup(_teardown(lambda a=http["ApiId"]: agw.delete_api(ApiId=a), "NotFoundException"))
    http_id = http["ApiId"]
    assert re.fullmatch(r"[a-z0-9]{10}", http_id), f"CreateApi returned ApiId {http_id!r}"
    integrations = _items(agw.get_integrations, ApiId=http_id)
    assert len(integrations) == 1, f"HTTP quick create made {len(integrations)} integrations"
    integration_id = integrations[0]["IntegrationId"]
    assert re.fullmatch(r"[a-z0-9]{7}", integration_id), (
        f"the quick-create integration has IntegrationId {integration_id!r}"
    )
    got = {k: integrations[0].get(k) for k in ("IntegrationType", "IntegrationUri")}
    want = {"IntegrationType": "HTTP_PROXY", "IntegrationUri": _TARGET}
    assert got == want, f"the quick-create integration is {got!r}, expected {want!r}"
    routes = [(r["RouteKey"], r.get("Target")) for r in _items(agw.get_routes, ApiId=http_id)]
    assert routes == [("$default", f"integrations/{integration_id}")], (
        f"HTTP quick create made routes {routes!r}"
    )
    stages = [(s["StageName"], s.get("AutoDeploy")) for s in _items(agw.get_stages, ApiId=http_id)]
    assert stages == [("$default", True)], f"HTTP quick create made stages {stages!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
