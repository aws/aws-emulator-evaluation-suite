"""tag-resources-on-http-api-reaches-its-native-tags."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-on-http-api-reaches-its-native-tags"
GROUP = "tagging"
SERVICES = ["resourcegroupstaggingapi"]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float):
    """Re-read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _indexed(rgt, key: str) -> dict:
    """ARN -> tag dict for every resource the tagging index lists under ``key``."""
    found, token = {}, None
    while True:
        page = rgt.get_resources(TagFilters=[{"Key": key}], **({"PaginationToken": token} if token else {}))
        for item in page["ResourceTagMappingList"]:
            found[item["ResourceARN"]] = {t["Key"]: t["Value"] for t in item["Tags"]}
        token = page.get("PaginationToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """TagResources and UntagResources accept an HTTP API's ARN: the tag appears in and leaves the
    API's own tags, and the tag query lists the API under the key and then stops listing it.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_TagResources.html
    """
    apigw = ctx.client("apigatewayv2")
    rgt = ctx.client("resourcegroupstaggingapi")
    left = ctx.time_left()
    budget = 240.0 if left is None else max(30.0, min(240.0, (left - 60.0) / 2))

    created = apigw.create_api(Name=ctx.unique_name("sim2real-rgt-http-"), ProtocolType="HTTP",
                               Tags={"sim2real": CHECK})
    api_id = created["ApiId"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api(ApiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateApi returned ApiId {api_id!r}, not 10 lowercase alphanumerics"
    api_arn = f"arn:aws:apigateway:{ctx.region}::/apis/{api_id}"

    key = ctx.unique_name("sim2real-http-api-owner-")
    value = "billing-team"

    tagged = rgt.tag_resources(ResourceARNList=[api_arn], Tags={key: value})
    assert tagged["FailedResourcesMap"] == {}, (
        f"TagResources on the HTTP API reported failures {tagged['FailedResourcesMap']!r}, expected none"
    )

    native = _wait_for(lambda: apigw.get_tags(ResourceArn=api_arn)["Tags"],
                       lambda t: t.get(key) == value, "the API's own tags showing the new key", budget)
    assert native == {"sim2real": CHECK, key: value}, (
        f"GetTags on the API returned {native!r}, expected the create-time tag plus {key!r}={value!r}"
    )

    listed = _wait_for(lambda: _indexed(rgt, key), lambda m: api_arn in m,
                       "GetResources listing the API under the new key", budget)
    assert listed[api_arn] == {"sim2real": CHECK, key: value}, (
        f"GetResources gave the API tags {listed[api_arn]!r}, expected both its tags"
    )

    untagged = rgt.untag_resources(ResourceARNList=[api_arn], TagKeys=[key])
    assert untagged["FailedResourcesMap"] == {}, (
        f"UntagResources on the HTTP API reported failures {untagged['FailedResourcesMap']!r}, expected none"
    )

    after = _wait_for(lambda: apigw.get_tags(ResourceArn=api_arn)["Tags"],
                      lambda t: key not in t, "the API's own tags dropping the key", budget)
    assert after == {"sim2real": CHECK}, (
        f"after UntagResources GetTags returned {after!r}, expected only the create-time tag"
    )

    gone = _wait_for(lambda: _indexed(rgt, key), lambda m: api_arn not in m,
                     "GetResources no longer listing the API under the removed key", budget)
    assert api_arn not in gone, f"the API is still listed under the removed key: {sorted(gone)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
