"""create-event-api-without-event-config-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-api-without-event-config-rejected"
GROUP = "event-api"
SERVICES = ["appsync"]

_ONLY_KEY = [{"authType": "API_KEY"}]


def _refusal(call):
    """(code, message) of the refused ``call``; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"CreateApi with no eventConfig was accepted: {answer!r}")


def _apis_named(appsync, name: str) -> list[str]:
    """Ids of every Event API in the Region whose name is ``name``."""
    found = []
    for page in appsync.get_paginator("list_apis").paginate():
        found.extend(a["apiId"] for a in page["apis"] if a["name"] == name)
    return found


def _listed_as(appsync, name: str, want: list[str], ctx) -> list[str]:
    """Poll ListApis until the ids named ``name`` equal ``want``; raise when they never do."""
    deadline = time.monotonic() + min(60.0, (ctx.time_left() or 900.0) - 30.0)
    while True:
        seen = _apis_named(appsync, name)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"ListApis shows {len(seen)} API(s) named {name!r}, not {len(want)}")
        time.sleep(2)


def _drop_named(appsync, name: str):
    def undo() -> None:
        for api_id in _apis_named(appsync, name):
            try:
                appsync.delete_api(apiId=api_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NotFoundException":
                    raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateApi with no eventConfig is refused with ValidationException and creates no API,
    while the same name with an API_KEY eventConfig creates one that reads back that configuration.

    Reference: https://docs.aws.amazon.com/appsync/latest/APIReference/API_CreateApi.html
    """
    raw = ctx.client("appsync", config=Config(parameter_validation=False))
    appsync = ctx.client("appsync")
    name = ctx.unique_name()
    labels = {"check": CHECK}
    # Registered before the refused call, so an API a target wrongly creates is still deleted.
    ctx.on_cleanup(_drop_named(appsync, name))

    code, message = _refusal(lambda: raw.create_api(name=name, tags=labels))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'eventConfig' failed to satisfy constraint: "
        "Member must not be null",
    ), (
        f"CreateApi with no eventConfig answered {code!r} {message!r}"
    )
    assert _apis_named(appsync, name) == [], "the refused CreateApi left an API of that name"

    config = {
        "authProviders": _ONLY_KEY, "connectionAuthModes": _ONLY_KEY,
        "defaultPublishAuthModes": _ONLY_KEY, "defaultSubscribeAuthModes": _ONLY_KEY,
    }
    api = appsync.create_api(name=name, tags=labels, eventConfig=config)["api"]
    api_id = api["apiId"]
    assert re.fullmatch(r"[a-z0-9]+", api_id), f"CreateApi apiId has the wrong shape: {api_id!r}"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:appsync:{re.escape(ctx.region)}:{ctx.account}:apis/[a-z0-9]+",
        api["apiArn"],
    ) and api["apiArn"].rsplit("/", 1)[1] == api_id and api["name"] == name, (
        f"CreateApi returned {api!r}"
    )
    read = appsync.get_api(apiId=api_id)["api"]["eventConfig"]
    for member, want in config.items():
        assert read[member] == want, f"GetApi {member} is {read[member]!r}, expected {want!r}"
    # Once the control is listed, its id alone carries the shared name: a refused call that
    # still created an API, however late it is listed, makes this a second id.
    _listed_as(appsync, name, [api_id], ctx)
    assert _apis_named(appsync, name) == [api_id], "an API other than the control carries the name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
