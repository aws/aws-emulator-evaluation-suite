"""api-key-listing-agrees-with-single-read-after-update."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-listing-agrees-with-single-read-after-update"
GROUP = "api-keys"
SERVICES = ["apigateway"]

# Every member the ApiKey shape carries; the list item and the single read must agree on each.
_FIELDS = (
    "createdDate", "customerId", "description", "enabled", "id",
    "lastUpdatedDate", "name", "stageKeys", "tags", "value",
)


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


def _listed(ag, name: str, key_id: str) -> list:
    """Every GetApiKeys item carrying ``key_id``, values included, over all pages."""
    pages = ag.get_paginator("get_api_keys").paginate(nameQuery=name, includeValues=True)
    return [item for page in pages for item in page["items"] if item["id"] == key_id]


def _listed_when(ag, name: str, key_id: str, ready, budget_s: float = 90.0) -> dict:
    """The single listed item for ``key_id`` once ``ready(item)`` holds; raises on timeout."""
    deadline = time.monotonic() + budget_s
    seen: list = []
    while True:
        seen = _listed(ag, name, key_id)
        if len(seen) == 1 and ready(seen[0]):
            return seen[0]
        if time.monotonic() > deadline:
            shown = [{k: v for k, v in item.items() if k != "value"} for item in seen]
            raise AssertionError(f"GetApiKeys never settled on the key within {budget_s}s: {shown!r}")
        time.sleep(3)


def _compare(listed: dict, single: dict, when: str) -> None:
    for field in _FIELDS:
        assert field in single, f"{when}: GetApiKey omitted {field!r}; members were {sorted(single)}"
        assert field in listed, f"{when}: the GetApiKeys item omitted {field!r}; members were {sorted(listed)}"
        if field == "value":
            assert listed["value"] == single["value"], f"{when}: the listed key value differs from GetApiKey's"
            continue
        assert listed[field] == single[field], (
            f"{when}: {field} differs: GetApiKeys {listed[field]!r}, GetApiKey {single[field]!r}"
        )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A key's GetApiKeys item and its GetApiKey read agree on every ApiKey member, values
    included, both as created and after an update that changes description, enabled and tags.
    """
    ag = ctx.client("apigateway")
    stage = "live"

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-keyagree-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root_id = ag.get_resources(restApiId=api_id)["items"][0]["id"]
    ag.put_method(restApiId=api_id, resourceId=root_id, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(
        restApiId=api_id, resourceId=root_id, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.create_deployment(restApiId=api_id, stageName=stage)

    name = ctx.unique_name("sim2real-keyagree-")
    created = ag.create_api_key(
        name=name,
        description="sim2real key before update",
        enabled=True,
        customerId="example-customer-17",
        stageKeys=[{"restApiId": api_id, "stageName": stage}],
        tags={"sim2real": CHECK, "tier": "bronze"},
    )
    key_id = created["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_api_key(apiKey=key_id), "NotFoundException"))

    single = ag.get_api_key(apiKey=key_id, includeValue=True)
    assert single["value"] == created["value"], "GetApiKey returned a value other than the one CreateApiKey minted"
    assert single["stageKeys"] == [f"{api_id}/{stage}"], (
        f"stageKeys should name the bound stage as restApiId/stageName, got {len(single['stageKeys'])} entries"
    )
    listed = _listed_when(ag, name, key_id, lambda item: True)
    _compare(listed, single, "as created")

    ag.update_api_key(
        apiKey=key_id,
        patchOperations=[
            {"op": "replace", "path": "/description", "value": "sim2real key after update"},
            {"op": "replace", "path": "/enabled", "value": "false"},
        ],
    )
    ag.tag_resource(
        resourceArn=f"arn:aws:apigateway:{ctx.region}::/apikeys/{key_id}", tags={"tier": "silver"}
    )

    single = ag.get_api_key(apiKey=key_id, includeValue=True)
    assert single["description"] == "sim2real key after update", (
        f"GetApiKey description after update is {single['description']!r}"
    )
    assert single["enabled"] is False, f"GetApiKey enabled after update is {single['enabled']!r}"
    assert single["tags"] == {"sim2real": CHECK, "tier": "silver"}, f"GetApiKey tags after TagResource are {single['tags']!r}"
    listed = _listed_when(
        ag, name, key_id,
        lambda item: item.get("enabled") is False and item.get("tags", {}).get("tier") == "silver",
    )
    _compare(listed, single, "after update")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
