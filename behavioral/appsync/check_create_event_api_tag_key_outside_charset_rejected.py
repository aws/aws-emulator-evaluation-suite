"""create-event-api-tag-key-outside-charset-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-api-tag-key-outside-charset-rejected"
GROUP = "event-api-tags"
SERVICES = ["appsync"]

_IAM_ONLY = [{"authType": "AWS_IAM"}]
_EVENT_CONFIG = {
    "authProviders": _IAM_ONLY,
    "connectionAuthModes": _IAM_ONLY,
    "defaultPublishAuthModes": _IAM_ONLY,
    "defaultSubscribeAuthModes": _IAM_ONLY,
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


def _apis_named(appsync, name: str) -> list[dict]:
    """Every Event API in the Region whose name is ``name``, across all pages."""
    found, token = [], None
    while True:
        page = appsync.list_apis(**({"nextToken": token} if token else {}))
        found += [a for a in page.get("apis", []) if a["name"] == name]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Event API tag key outside the tag character set ('#') is refused and no API is made;
    the same create with a hyphen in place of '#' succeeds and its tags read back.
    """
    appsync = ctx.client("appsync")
    name = ctx.unique_name("sim2real-evtag-")

    try:
        made = appsync.create_api(
            name=name, eventConfig=_EVENT_CONFIG, tags={"cost#centre": "research"}
        )
    except ClientError as exc:
        err = exc.response["Error"]
        refused = (err["Code"], err.get("Message", ""))
    else:
        stray = made["api"]["apiId"]
        ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=stray), "NotFoundException"))
        raise AssertionError(f"a tag key holding '#' was accepted: {made['api']!r}")
    assert refused == (
        "BadRequestException",
        "Tags can only contain letters, numbers, spaces, and the following special characters: "
        "_ . : / = + - @",
    ), f"a tag key holding '#' was refused with {refused!r}"

    leaked = _apis_named(appsync, name)
    assert leaked == [], f"the refused create still left {len(leaked)} API(s) named like the request"

    control = appsync.create_api(
        name=name,
        eventConfig=_EVENT_CONFIG,
        tags={"cost-centre": "research", "sim2real": CHECK},
    )["api"]
    api_id = control["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    stored = appsync.list_tags_for_resource(resourceArn=control["apiArn"])["tags"]
    assert stored == {"cost-centre": "research", "sim2real": CHECK}, (
        f"the accepted API's tags read back as {stored!r}"
    )
    listed: list[str] = []
    for attempt in range(8):
        listed = [a["apiId"] for a in _apis_named(appsync, name)]
        if listed == [api_id]:
            break
        time.sleep(min(2**attempt, 8))
    assert listed == [api_id], f"ListApis shows {len(listed)} API(s) by that name, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
