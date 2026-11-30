"""create-event-api-tag-count-outside-bounds-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-api-tag-count-outside-bounds-rejected"
GROUP = "tagging"
SERVICES = ["appsync"]

_IAM_MODE = [{"authType": "AWS_IAM"}]
_EVENT_CONFIG = {
    "authProviders": _IAM_MODE,
    "connectionAuthModes": _IAM_MODE,
    "defaultPublishAuthModes": _IAM_MODE,
    "defaultSubscribeAuthModes": _IAM_MODE,
}


def _refusal(ctx, appsync, name, tag_map):
    """(code, message) of a CreateApi refusal; an API created by mistake is deleted, then raises."""
    try:
        made = appsync.create_api(name=name, eventConfig=_EVENT_CONFIG, tags=tag_map)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    api_id = made["api"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    raise AssertionError(f"CreateApi with {len(tag_map)} tags was accepted: {made['api']!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _api_names(appsync):
    names = set()
    for page in appsync.get_paginator("list_apis").paginate():
        names.update(a["name"] for a in page["apis"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An Event API takes between 1 and 50 tags: 51 tags and an empty map are refused and create
    nothing, while exactly 50 tags are stored and listed back in full.
    """
    appsync = ctx.client("appsync")
    over_name = ctx.unique_name("sim2real-evt-over-")
    empty_name = ctx.unique_name("sim2real-evt-empty-")
    full_name = ctx.unique_name("sim2real-evt-full-")

    fifty = {"sim2real": CHECK}
    fifty.update({f"label{i:02d}": f"v{i}" for i in range(49)})
    assert len(fifty) == 50, f"the boundary map holds {len(fifty)} tags, not 50"
    fifty_one = dict(fifty, label49="v49")

    code, message = _refusal(ctx, appsync, over_name, fifty_one)
    assert (code, message) == (
        "BadRequestException", "The resultant tag set must not have more than 50 user tags."
    ), f"51 tags drew {(code, message)!r}"

    code, message = _refusal(ctx, appsync, empty_name, {})
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'tags' failed to satisfy constraint:"
        " Member must have length greater than or equal to 1",
    ), (
        f"an empty tag map drew {(code, message)!r}"
    )

    api = appsync.create_api(name=full_name, eventConfig=_EVENT_CONFIG, tags=fifty)["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    stored = appsync.get_api(apiId=api_id)["api"].get("tags")
    assert stored == fifty, f"GetApi returned {len(stored or {})} tags, differing from the 50 sent"
    listed = appsync.list_tags_for_resource(resourceArn=api["apiArn"])["tags"]
    assert listed == fifty, f"ListTagsForResource returned {len(listed)} tags, not the 50 sent"

    names = _api_names(appsync)
    assert full_name in names, "the API created with 50 tags is missing from ListApis"
    leaked = sorted({over_name, empty_name} & names)
    assert not leaked, f"{len(leaked)} refused CreateApi call(s) still produced an API"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
