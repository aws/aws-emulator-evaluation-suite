"""deployment-listing-agrees-with-single-read-per-snapshot."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-listing-agrees-with-single-read-per-snapshot"
GROUP = "deployments"
SERVICES = ["apigateway"]

_FIELDS = ("createdDate", "description", "id")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _mock(ag, api_id: str, resource_id: str, verb: str, **method) -> None:
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod=verb, authorizationType="NONE", **method)
    ag.put_integration(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb, type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )


def _listed(ag, api_id: str) -> dict:
    pages = ag.get_paginator("get_deployments").paginate(restApiId=api_id)
    return {d["id"]: d for page in pages for d in page["items"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetDeployments items and GetDeployment agree on id, description and createdDate, carry no
    apiSummary unless embedded, and the embedded apiSummary is the snapshot taken at each deployment.
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-depagree-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root_id = ag.get_resources(restApiId=api_id)["items"][0]["id"]

    _mock(ag, api_id, root_id, "GET")
    first = ag.create_deployment(restApiId=api_id, description="sim2real snapshot one")["id"]

    child = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="ledger")["id"]
    _mock(ag, api_id, child, "POST", apiKeyRequired=True)
    second = ag.create_deployment(restApiId=api_id, description="sim2real snapshot two")["id"]

    deadline = time.monotonic() + 60
    while True:
        listed = _listed(ag, api_id)
        if {first, second} <= set(listed):
            break
        assert time.monotonic() < deadline, f"GetDeployments listed {len(listed)} of the 2 deployments after 60s"
        time.sleep(3)
    assert len(listed) == 2, f"the new API lists {len(listed)} deployments, expected the 2 it created"

    summaries = {}
    for dep_id in (first, second):
        item = listed[dep_id]
        assert sorted(item) == sorted(_FIELDS), (
            f"a GetDeployments item carries {sorted(item)}, expected exactly {sorted(_FIELDS)}"
        )
        plain = ag.get_deployment(restApiId=api_id, deploymentId=dep_id)
        assert "apiSummary" not in plain, (
            f"GetDeployment without embed returned apiSummary {plain['apiSummary']!r}"
        )
        single = ag.get_deployment(restApiId=api_id, deploymentId=dep_id, embed=["apisummary"])
        for field in _FIELDS:
            assert item[field] == single.get(field) == plain.get(field), (
                f"{field} differs: GetDeployments {item[field]!r}, GetDeployment {plain.get(field)!r}, "
                f"embedded {single.get(field)!r}"
            )
        summaries[dep_id] = single.get("apiSummary")

    get_snapshot = {"authorizationType": "NONE", "apiKeyRequired": False}
    assert summaries[first] == {"/": {"GET": get_snapshot}}, (
        f"the first deployment's apiSummary is {summaries[first]!r}"
    )
    assert summaries[second] == {
        "/": {"GET": get_snapshot},
        "/ledger": {"POST": {"authorizationType": "NONE", "apiKeyRequired": True}},
    }, f"the second deployment's apiSummary is {summaries[second]!r}"
    assert listed[first]["description"] == "sim2real snapshot one", (
        f"the first deployment's description is {listed[first]['description']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
