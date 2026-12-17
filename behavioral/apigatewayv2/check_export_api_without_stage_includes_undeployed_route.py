"""export-api-without-stage-includes-undeployed-route."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-api-without-stage-includes-undeployed-route"
GROUP = "export"
SERVICES = ["apigatewayv2"]


def _teardown(undo, *not_found: str):
    """A cleanup calling ``undo()``; only the listed not-found codes mean already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _paths(v2, api_id: str, **extra) -> set[str]:
    body = v2.export_api(ApiId=api_id, OutputType="JSON", Specification="OAS30", **extra)["body"]
    return set(json.loads(body.read()).get("paths", {}))


def _deploy(ctx, v2, api_id: str, stage: str) -> str:
    """Deploy the API to ``stage`` and wait until the deployment reports DEPLOYED."""
    dep = v2.create_deployment(ApiId=api_id, StageName=stage)["DeploymentId"]
    deadline = time.monotonic() + min(120.0, ctx.time_left() or 120.0)
    while True:
        status = v2.get_deployment(ApiId=api_id, DeploymentId=dep)["DeploymentStatus"]
        if status == "DEPLOYED":
            return dep
        assert status != "FAILED", f"deployment to {stage!r} ended FAILED"
        assert time.monotonic() < deadline, f"deployment still {status!r} at the deadline"
        time.sleep(1)


def _route(v2, api_id: str, path: str) -> None:
    integ = v2.create_integration(
        ApiId=api_id,
        IntegrationType="HTTP_PROXY",
        IntegrationMethod="GET",
        IntegrationUri=f"https://example.com{path}",
        PayloadFormatVersion="1.0",
    )["IntegrationId"]
    v2.create_route(ApiId=api_id, RouteKey=f"GET {path}", Target=f"integrations/{integ}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With no stage named, ExportApi exports the latest configuration, an undeployed route
    included; naming a stage exports what was deployed to it, until a new deployment.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-export.html
    """
    v2 = ctx.client("apigatewayv2")
    api_id = v2.create_api(
        Name=ctx.unique_name("sim2real-expstg-"), ProtocolType="HTTP", Tags={"sim2real": CHECK}
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))

    stage = "live"
    v2.create_stage(ApiId=api_id, StageName=stage, AutoDeploy=False, Tags={"sim2real": CHECK})
    _route(v2, api_id, "/first")
    first_dep = _deploy(ctx, v2, api_id, stage)
    got = v2.get_stage(ApiId=api_id, StageName=stage)["DeploymentId"]
    assert got == first_dep, "the stage does not point at the deployment just made"

    deployed = _paths(v2, api_id, StageName=stage)
    assert deployed == {"/first"}, f"stage export after the first deployment: {sorted(deployed)!r}"

    _route(v2, api_id, "/second")

    latest = _paths(v2, api_id)
    assert latest == {"/first", "/second"}, (
        f"stageless export must hold the undeployed route too, got {sorted(latest)!r}"
    )
    held = _paths(v2, api_id, StageName=stage)
    assert held == {"/first"}, (
        f"stage export must keep the deployed configuration only, got {sorted(held)!r}"
    )

    _deploy(ctx, v2, api_id, stage)
    redeployed = _paths(v2, api_id, StageName=stage)
    assert redeployed == {"/first", "/second"}, (
        f"stage export after redeploying: {sorted(redeployed)!r}, expected both routes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
