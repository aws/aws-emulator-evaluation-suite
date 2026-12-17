"""export-api-without-stage-includes-undeployed-routes."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-api-without-stage-includes-undeployed-routes"
GROUP = "export"
SERVICES = ["apigatewayv2"]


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _deployed(agw, api_id: str, deployment_id: str) -> str:
    """The deployment's status once it leaves PENDING, polled within a bound."""
    deadline = time.monotonic() + 60
    while True:
        status = agw.get_deployment(ApiId=api_id, DeploymentId=deployment_id)["DeploymentStatus"]
        if status != "PENDING" or time.monotonic() > deadline:
            return status
        time.sleep(2)


def _paths(agw, api_id: str, **stage) -> list[str]:
    """Sorted OpenAPI path keys of an export, of the stage when one is named."""
    body = agw.export_api(ApiId=api_id, OutputType="JSON", Specification="OAS30", **stage)["body"]
    return sorted(json.loads(body.read())["paths"])


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ExportApi without StageName reflects the API's latest routes, deployed or not, while a stage
    export holds only what its deployment captured until the API is deployed again.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-export.html
    """
    agw = ctx.client("apigatewayv2")

    backend = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-exp-backend-"),
        ProtocolType="HTTP",
        DisableExecuteApiEndpoint=True,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda i=backend["ApiId"]: agw.delete_api(ApiId=i), "NotFoundException"))

    api_id = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-exp-api-"),
        ProtocolType="HTTP",
        DisableExecuteApiEndpoint=True,
        Tags={"sim2real": CHECK},
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    integration_id = agw.create_integration(
        ApiId=api_id,
        IntegrationType="HTTP_PROXY",
        IntegrationMethod="GET",
        IntegrationUri=backend["ApiEndpoint"] + "/catalog",
        PayloadFormatVersion="1.0",
    )["IntegrationId"]
    agw.create_route(ApiId=api_id, RouteKey="GET /shipped", Target=f"integrations/{integration_id}")
    agw.create_stage(ApiId=api_id, StageName="release", Tags={"sim2real": CHECK})
    first = agw.create_deployment(ApiId=api_id, StageName="release")["DeploymentId"]
    status = _deployed(agw, api_id, first)
    assert status == "DEPLOYED", f"the first deployment settled as {status!r}"

    agw.create_route(ApiId=api_id, RouteKey="GET /drafted", Target=f"integrations/{integration_id}")

    latest = _paths(agw, api_id)
    assert latest == ["/drafted", "/shipped"], f"the stage-less export lists paths {latest!r}"
    staged = _paths(agw, api_id, StageName="release")
    assert staged == ["/shipped"], f"the stage export before redeploying lists paths {staged!r}"

    got = _refusal(lambda: _paths(agw, api_id, StageName="unreleased"))
    assert got == ("NotFoundException", "Invalid stage identifier specified"), (
        f"exporting a stage the API does not have was answered {got!r}"
    )

    second = agw.create_deployment(ApiId=api_id, StageName="release")["DeploymentId"]
    status = _deployed(agw, api_id, second)
    assert status == "DEPLOYED", f"the redeployment settled as {status!r}"
    redeployed = _paths(agw, api_id, StageName="release")
    assert redeployed == ["/drafted", "/shipped"], (
        f"the stage export after redeploying lists paths {redeployed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
