"""documentation-part-properties-json-preserved."""
from __future__ import annotations

import time
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "documentation-part-properties-json-preserved"
GROUP = "state-machine"
SERVICES = ["apigateway"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A documentation part's nested properties JSON blob is stored and returned unchanged."""
    apigw = ctx.client("apigateway")

    api = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-behav-docpart-"),
        tags={"sim2real-check": CHECK},
    )
    rest_api_id = api["id"]
    ctx.on_cleanup(lambda: _drop_rest_api(apigw, rest_api_id))

    properties_obj = {
        "description": "A widget resource",
        "nested": {
            "list": [1, 2, 3],
            "flag": True,
            "inner": {"key": "value", "count": 0},
        },
        "tags": ["alpha", "beta"],
    }
    properties_json = json.dumps(properties_obj)

    part = apigw.create_documentation_part(
        restApiId=rest_api_id,
        location={"type": "API"},
        properties=properties_json,
    )
    part_id = part["id"]

    fetched = apigw.get_documentation_part(
        restApiId=rest_api_id, documentationPartId=part_id
    )
    returned_props = json.loads(fetched["properties"])

    assert returned_props == properties_obj, (
        f"documentation part properties changed: {returned_props!r} != {properties_obj!r}"
    )
    assert fetched["properties"] == properties_json, (
        f"the stored properties text must be byte-identical, got {fetched['properties']!r}"
    )
    listed = [p["id"] for p in apigw.get_documentation_parts(restApiId=rest_api_id)["items"]]
    assert listed == [part_id], f"GetDocumentationParts must list exactly the one part, got {listed!r}"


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
