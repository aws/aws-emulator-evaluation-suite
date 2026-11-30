"""create-api-tag-key-over-128-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-api-tag-key-over-128-characters-rejected"
GROUP = "tag-limits"
SERVICES = ["appsync"]

_IAM = [{"authType": "AWS_IAM"}]
_EVENT_CONFIG = {
    "authProviders": _IAM,
    "connectionAuthModes": _IAM,
    "defaultPublishAuthModes": _IAM,
    "defaultSubscribeAuthModes": _IAM,
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _api_names(appsync) -> set[str]:
    names = set()
    for page in appsync.get_paginator("list_apis").paginate():
        names.update(a["name"] for a in page["apis"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateApi stores a tag key of exactly 128 characters and refuses a 129-character key
    with BadRequestException, creating no Event API.
    """
    appsync = ctx.client("appsync")
    long_key = "Limit" + "k" * 123
    assert len(long_key) == 128, f"built a {len(long_key)}-character key"

    kept_name = ctx.unique_name("sim2real-tagkey-ok-")[:50]
    kept = appsync.create_api(
        name=kept_name, eventConfig=_EVENT_CONFIG,
        tags={"sim2real": CHECK, long_key: "at-limit"},
    )["api"]
    ctx.on_cleanup(_teardown(lambda a=kept["apiId"]: appsync.delete_api(apiId=a),
                             "NotFoundException"))
    stored = appsync.list_tags_for_resource(resourceArn=kept["apiArn"])["tags"]
    assert stored.get(long_key) == "at-limit", (
        f"the 128-character key read back as {stored.get(long_key)!r}; keys {sorted(stored)!r}"
    )

    refused_name = ctx.unique_name("sim2real-tagkey-over-")[:50]
    over_key = long_key + "x"
    try:
        made = appsync.create_api(
            name=refused_name, eventConfig=_EVENT_CONFIG,
            tags={over_key: "over-limit"},
        )["api"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(_teardown(lambda a=made["apiId"]: appsync.delete_api(apiId=a),
                                 "NotFoundException"))
        raise AssertionError(f"a {len(over_key)}-character tag key was accepted on CreateApi")
    assert got == ("BadRequestException", (
        f"1 validation error detected: Value '{{{over_key}=over-limit}}' at 'addedTags' failed "
        "to satisfy constraint: Map keys must satisfy constraint: [Member must have length "
        "less than or equal to 128, Member must have length greater than or equal to 1]"
    )), (
        f"a {len(over_key)}-character tag key was refused with {got!r}"
    )

    # a listing may trail the create: wait until the kept API is listed, then read absence
    deadline = time.monotonic() + 60
    names = _api_names(appsync)
    while kept_name not in names and time.monotonic() < deadline:
        time.sleep(2)
        names = _api_names(appsync)
    assert refused_name not in names, "the refused CreateApi left an Event API behind"
    assert kept_name in names, "the Event API created at the limit is missing from ListApis"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
