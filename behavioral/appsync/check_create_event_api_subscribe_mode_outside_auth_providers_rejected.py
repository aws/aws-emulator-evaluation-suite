"""create-event-api-subscribe-mode-outside-auth-providers-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-api-subscribe-mode-outside-auth-providers-rejected"
GROUP = "event-api"
SERVICES = ["appsync"]

_KEY = {"authType": "API_KEY"}
_IAM = {"authType": "AWS_IAM"}


def _ids_named(appsync, name: str) -> list[str]:
    """Ids of every Event API in the Region named ``name``."""
    return [a["apiId"] for page in appsync.get_paginator("list_apis").paginate()
            for a in page["apis"] if a["name"] == name]


def _delete_every(appsync, name: str):
    """Cleanup deleting each API named ``name``; only a not-found answer counts as gone."""
    def undo() -> None:
        for api_id in _ids_named(appsync, name):
            try:
                appsync.delete_api(apiId=api_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NotFoundException":
                    raise

    return undo


def _refused(call):
    """(code, message) of the refused ``call``; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"CreateApi was accepted with defaultSubscribeAuthModes outside authProviders: {answer!r}")


def _config(providers: list) -> dict:
    """An eventConfig whose defaultSubscribeAuthModes is AWS_IAM and every other mode API_KEY."""
    return {"authProviders": providers, "connectionAuthModes": [_KEY],
            "defaultSubscribeAuthModes": [_IAM], "defaultPublishAuthModes": [_KEY]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateApi whose defaultSubscribeAuthModes names AWS_IAM while authProviders holds only API_KEY is refused
    with BadRequestException and creates nothing; declaring AWS_IAM as a provider admits it.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/configure-event-api-auth.html
    """
    appsync = ctx.client("appsync")
    labels = {"check": CHECK}
    refused_name = ctx.unique_name()
    # Registered before the call, so an API a target wrongly creates is still deleted.
    ctx.on_cleanup(_delete_every(appsync, refused_name))
    got = _refused(lambda: appsync.create_api(
        name=refused_name, tags=labels, eventConfig=_config([_KEY])))
    assert got == ("BadRequestException", "Event API configuration default subscribe auth type contains an invalid auth type."), (
        f"CreateApi with defaultSubscribeAuthModes outside authProviders answered {got!r}"
    )
    assert _ids_named(appsync, refused_name) == [], "the refused CreateApi left an API behind"

    kept_name = ctx.unique_name()
    ctx.on_cleanup(_delete_every(appsync, kept_name))
    api = appsync.create_api(name=kept_name, tags=labels, eventConfig=_config([_KEY, _IAM]))["api"]
    api_id = api["apiId"]
    assert re.fullmatch(r"[a-z0-9]+", api_id), f"CreateApi apiId has the wrong shape: {api_id!r}"
    arn_form = rf"arn:aws[a-z-]*:appsync:{re.escape(ctx.region)}:{ctx.account}:apis/[a-z0-9]+"
    assert api["name"] == kept_name and re.fullmatch(arn_form, api["apiArn"]), (
        f"CreateApi returned {api!r}"
    )
    assert api["apiArn"].rsplit("/", 1)[1] == api_id, f"apiArn does not end in apiId: {api!r}"
    read = appsync.get_api(apiId=api_id)["api"]["eventConfig"]
    sent = _config([_KEY, _IAM])
    for mode in ("connectionAuthModes", "defaultPublishAuthModes", "defaultSubscribeAuthModes"):
        assert read[mode] == sent[mode], f"GetApi {mode} is {read[mode]!r}, expected {sent[mode]!r}"
    assert sorted(p["authType"] for p in read["authProviders"]) == ["API_KEY", "AWS_IAM"], (
        f"GetApi authProviders is {read['authProviders']!r}"
    )
    deadline = time.monotonic() + min(60.0, (ctx.time_left() or 900.0) - 30.0)
    listed = _ids_named(appsync, kept_name)
    while listed != [api_id] and time.monotonic() < deadline:
        time.sleep(2)
        listed = _ids_named(appsync, kept_name)
    assert listed == [api_id], f"ListApis shows {len(listed)} API(s) named {kept_name!r}, not 1"
    # Re-read once the control is listed, so a refused API listed late is still seen.
    assert _ids_named(appsync, refused_name) == [], "the refused CreateApi left an API behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
