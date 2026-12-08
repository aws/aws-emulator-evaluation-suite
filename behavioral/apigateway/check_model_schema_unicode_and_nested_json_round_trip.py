"""model-schema-unicode-and-nested-json-round-trip."""
from __future__ import annotations

import time
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "model-schema-unicode-and-nested-json-round-trip"
GROUP = "state-machine"
SERVICES = ["apigateway"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A model schema with unicode characters and deep nesting survives CreateModel/GetModel unchanged."""
    apigw = ctx.client("apigateway")

    api = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-behav-model-"),
        tags={"sim2real": "model-schema-unicode-and-nested-json-round-trip"},
    )
    rest_api_id = api["id"]
    ctx.on_cleanup(lambda: _drop_rest_api(apigw, rest_api_id))

    schema_obj = {
        "$schema": "http://json-schema.org/draft-04/schema#",
        "title": "cafe-menu",
        "type": "object",
        "properties": {
            "名前": {
                "type": "string",
                "description": "商品名 - unicode field café",
            },
            "nested": {
                "type": "object",
                "properties": {
                    "items": {"type": "array", "items": {"type": "string"}},
                    "emoji": {"type": "string", "description": "\U0001F389 celebration"},
                    "escaped": {"type": "string", "description": "quote\" backslash\\ tab\\t"},
                },
            },
        },
        "required": ["名前"],
    }
    schema_json = json.dumps(schema_obj, ensure_ascii=False)

    created = apigw.create_model(
        restApiId=rest_api_id,
        name="CafeModel",
        contentType="application/json",
        schema=schema_json,
    )

    fetched = apigw.get_model(restApiId=rest_api_id, modelName="CafeModel")
    returned_schema = json.loads(fetched["schema"])

    assert returned_schema == schema_obj, (
        f"model schema changed on round-trip: {returned_schema!r} != {schema_obj!r}"
    )
    assert (created.get("schema"), fetched.get("schema")) == (schema_json, schema_json), (
        f"CreateModel and GetModel must return the schema text byte-for-byte, got "
        f"{(created.get('schema'), fetched.get('schema'))!r}"
    )
    assert (fetched.get("name"), fetched.get("contentType")) == ("CafeModel", "application/json"), (
        f"GetModel name/contentType {(fetched.get('name'), fetched.get('contentType'))!r}"
    )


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
