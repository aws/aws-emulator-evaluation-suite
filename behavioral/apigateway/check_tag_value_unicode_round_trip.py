"""tag-value-unicode-round-trip."""
from __future__ import annotations

import time
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-value-unicode-round-trip"
GROUP = "state-machine"
SERVICES = ["apigateway"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Unicode characters in tag keys/values on a REST API resource survive a
    TagResource -> GetTags round-trip unchanged."""
    apigw = ctx.client("apigateway")

    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-behav-"))["id"]
    ctx.on_cleanup(lambda: _drop_rest_api(apigw, api_id))

    resource_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}"
    tags = {
        "ünïcödé-këy": "日本語-tëst_value",
        "plain": "válue-with-áccents",
    }

    apigw.tag_resource(resourceArn=resource_arn, tags=tags)

    got = apigw.get_tags(resourceArn=resource_arn)
    for key, value in tags.items():
        actual = got["tags"][key]
        assert actual == value, f"tag {key!r} did not round-trip unchanged: sent={value!r} got={actual!r}"
    api_tags = apigw.get_rest_api(restApiId=api_id).get("tags") or {}
    assert api_tags == tags, f"GetRestApi must carry the same unicode tags {tags!r}, got {api_tags!r}"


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
