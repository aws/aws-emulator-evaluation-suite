"""model-schema-numeric-precision-round-trip."""
from __future__ import annotations

import time
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "model-schema-numeric-precision-round-trip"
GROUP = "state-machine"
SERVICES = ["apigateway"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A model JSON schema with high-precision numeric literals is preserved byte-for-byte."""
    apigw = ctx.client("apigateway")

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-api-"),
        tags={"sim2real": "model-schema-numeric-precision-round-trip"},
    )["id"]
    ctx.on_cleanup(lambda: _drop_rest_api(apigw, api_id))

    # High-precision numeric literals that would be corrupted by a float round-trip
    # (e.g. json.loads -> json.dumps with default float parsing).
    schema = (
        '{"$schema":"http://json-schema.org/draft-04/schema#",'
        '"title":"Precise",'
        '"type":"object",'
        '"properties":{'
        '"pi":{"type":"number","default":3.14159265358979323846},'
        '"big":{"type":"number","minimum":123456789012345.6789},'
        '"tiny":{"type":"number","maximum":0.100000000000000005551115}'
        '}}'
    )

    model_name = ctx.unique_name("SimModel").replace("-", "")
    created = apigw.create_model(
        restApiId=api_id, name=model_name, contentType="application/json", schema=schema
    )
    ctx.on_cleanup(lambda: apigw.delete_model(restApiId=api_id, modelName=model_name))

    got = apigw.get_model(restApiId=api_id, modelName=model_name)
    assert got["schema"] == schema, (
        f"schema not preserved byte-for-byte: sent={schema!r} got={got['schema']!r}"
    )
    assert created.get("schema") == schema, (
        f"CreateModel must echo the schema byte-for-byte, got {created.get('schema')!r}"
    )
    assert (got.get("name"), got.get("contentType")) == (model_name, "application/json"), (
        f"GetModel name/contentType {(got.get('name'), got.get('contentType'))!r}"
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
