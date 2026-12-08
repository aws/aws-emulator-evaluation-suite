"""documentation-part-nested-properties-round-trip."""
from __future__ import annotations

import time
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "documentation-part-nested-properties-round-trip"
GROUP = "state-machine"
SERVICES = ["apigateway"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A documentation part's deeply nested JSON properties payload round-trips exactly."""
    apigw = ctx.client("apigateway")
    api_id = _create_rest_api(ctx)

    properties = {
        "description": "Ünïcödé docs: 説明テキスト",
        "tags": ["alpha", "bëta", "gámma"],
        "meta": {
            "level1": {
                "level2": {
                    "level3": [
                        "x",
                        "y",
                        {"deep": True, "count": 3, "note": "深い値"},
                    ]
                }
            }
        },
        "empty_list": [],
        "empty_obj": {},
    }
    properties_json = json.dumps(properties, ensure_ascii=False)

    created = apigw.create_documentation_part(
        restApiId=api_id,
        location={"type": "API"},
        properties=properties_json,
    )
    part_id = created["id"]

    got = apigw.get_documentation_part(restApiId=api_id, documentationPartId=part_id)
    assert got["properties"] == properties_json, "nested properties payload was not preserved exactly"
    assert created["properties"] == properties_json, (
        f"CreateDocumentationPart must echo the properties unchanged, got {created['properties']!r}"
    )
    assert (got["id"], got["location"]) == (part_id, {"type": "API"}), (
        f"GetDocumentationPart must return the part's id and API location, got "
        f"{(got['id'], got['location'])!r}"
    )


def _create_rest_api(ctx) -> str:
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-behav-"),
        tags={"sim2real": CHECK},
    )["id"]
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
