"""deployment-created-date-timestamp-precision-preserved."""
from __future__ import annotations

import time
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-created-date-timestamp-precision-preserved"
GROUP = "representation"
SERVICES = ["apigateway"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The createdDate timestamp returned inline by CreateDeployment must be the exact
    same instant (not rounded/truncated to a coarser unit by a separate read path) as
    the createdDate a subsequent GetDeployment call reports for the same deployment."""
    apigw = ctx.client("apigateway")
    api_id = _create_rest_api(ctx)
    root_id = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    apigw.put_method(
        restApiId=api_id, resourceId=root_id, httpMethod="GET", authorizationType="NONE"
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=root_id,
        httpMethod="GET",
        type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )

    created = apigw.create_deployment(restApiId=api_id)
    deployment_id = created["id"]
    ctx.on_cleanup(
        lambda: apigw.delete_deployment(restApiId=api_id, deploymentId=deployment_id)
    )
    created_ts = created["createdDate"]

    fetched = apigw.get_deployment(restApiId=api_id, deploymentId=deployment_id)
    fetched_ts = fetched["createdDate"]

    assert created_ts == fetched_ts, (
        f"createdDate differs between CreateDeployment ({created_ts!r}) and "
        f"GetDeployment ({fetched_ts!r}) for the same deployment"
    )
    assert fetched["id"] == deployment_id, (
        f"GetDeployment must return the deployment it was asked for, got id {fetched['id']!r}"
    )
    listed = {d["id"]: d["createdDate"] for d in apigw.get_deployments(restApiId=api_id)["items"]}
    assert listed == {deployment_id: created_ts}, (
        f"GetDeployments must list exactly the one deployment with the same createdDate, got {listed!r}"
    )


def _create_rest_api(ctx):
    apigw = ctx.client("apigateway")
    name = ctx.unique_name("sim2real-apigw-")
    resp = apigw.create_rest_api(name=name, tags={"sim2real": CHECK})
    api_id = resp["id"]
    ctx.on_cleanup(lambda: _drop_rest_api(apigw, api_id))
    return api_id


def _drop_rest_api(client, api_id: str) -> None:
    """DeleteRestApi, retried a bounded number of times while the per-account delete quota throttles."""
    for attempt in range(8):
        try:
            client.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(20.0, 2.0 * (attempt + 1)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
