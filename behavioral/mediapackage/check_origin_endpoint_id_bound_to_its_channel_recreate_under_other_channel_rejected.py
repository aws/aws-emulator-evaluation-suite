"""origin-endpoint-id-bound-to-its-channel-recreate-under-other-channel-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-endpoint-id-bound-to-its-channel-recreate-under-other-channel-rejected"
GROUP = "channel-binding"
SERVICES = ["mediapackage"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; an acceptance fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _endpoint_ids(mp, channel_id: str) -> set[str]:
    found = set()
    for page in mp.get_paginator("list_origin_endpoints").paginate(ChannelId=channel_id):
        found.update(e["Id"] for e in page["OriginEndpoints"])
    return found


def _until(predicate, what: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An origin endpoint stays on the channel it was created on: an update naming a channel is refused
    and changes nothing, and its id cannot be created under another channel until it is deleted.

    Reference: https://docs.aws.amazon.com/mediapackage/latest/apireference/origin_endpoints-id.html
    """
    mp = ctx.client("mediapackage")
    label = {"sim2real": CHECK}

    home = ctx.unique_name("sim2real-mp-home-")
    mp.create_channel(Id=home, Tags=label)
    ctx.on_cleanup(_teardown(lambda: mp.delete_channel(Id=home), "NotFoundException"))
    other = ctx.unique_name("sim2real-mp-other-")
    mp.create_channel(Id=other, Tags=label)
    ctx.on_cleanup(_teardown(lambda: mp.delete_channel(Id=other), "NotFoundException"))

    endpoint_id = ctx.unique_name("sim2real-mp-bound-")
    made = mp.create_origin_endpoint(Id=endpoint_id, ChannelId=home, HlsPackage={}, Tags=label)
    ctx.on_cleanup(_teardown(lambda: mp.delete_origin_endpoint(Id=endpoint_id), "NotFoundException"))
    assert made["ChannelId"] == home, f"new endpoint reports channel {made['ChannelId']!r}, expected {home!r}"

    def _name_other_channel(params, **_):
        body = json.loads(params["body"] or b"{}")
        body["channelId"] = other
        params["body"] = json.dumps(body).encode()

    hook = "before-call.mediapackage.UpdateOriginEndpoint"
    mp.meta.events.register(hook, _name_other_channel)
    try:
        refused = _refusal(lambda: mp.update_origin_endpoint(Id=endpoint_id, Description="sim2real moved", HlsPackage={}))
    finally:
        mp.meta.events.unregister(hook, _name_other_channel)
    assert refused == ("UnprocessableEntityException", "channelId is not permitted"), (
        f"an update naming another channel answered {refused!r}"
    )
    read = mp.describe_origin_endpoint(Id=endpoint_id)
    assert (read["ChannelId"], read.get("Description")) == (home, None), (
        f"the refused update left channel/description {(read['ChannelId'], read.get('Description'))!r}"
    )

    updated = mp.update_origin_endpoint(Id=endpoint_id, Description="sim2real moved", HlsPackage={})
    assert updated["ChannelId"] == home, f"a plain update reports channel {updated['ChannelId']!r}"
    read = mp.describe_origin_endpoint(Id=endpoint_id)
    assert (read["ChannelId"], read.get("Description")) == (home, "sim2real moved"), (
        f"after the plain update DescribeOriginEndpoint reads channel/description "
        f"{(read['ChannelId'], read.get('Description'))!r}"
    )
    assert _until(lambda: endpoint_id in _endpoint_ids(mp, home), "the home channel listing the endpoint")
    assert endpoint_id not in _endpoint_ids(mp, other), "the endpoint is listed under the other channel"

    got = _refusal(lambda: mp.create_origin_endpoint(Id=endpoint_id, ChannelId=other, HlsPackage={}, Tags=label))
    assert got == ("UnprocessableEntityException", f"originEndpoint with id={endpoint_id} already exists"), (
        f"re-creating the endpoint id under another channel answered {got!r}"
    )
    assert mp.describe_origin_endpoint(Id=endpoint_id)["ChannelId"] == home, "the refused create moved the endpoint"
    assert endpoint_id not in _endpoint_ids(mp, other), "the refused create listed the id under the other channel"

    mp.delete_origin_endpoint(Id=endpoint_id)
    gone = _refusal(lambda: mp.describe_origin_endpoint(Id=endpoint_id))
    assert gone == ("NotFoundException", f"originEndpoint with id={endpoint_id} not found"), f"a deleted endpoint read answered {gone!r}"

    def _recreate():
        try:
            return mp.create_origin_endpoint(Id=endpoint_id, ChannelId=other, HlsPackage={}, Tags=label)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "UnprocessableEntityException":
                return None
            raise

    moved = _until(_recreate, "re-creating the deleted id under the other channel")
    assert moved["ChannelId"] == other, f"the re-created endpoint reports channel {moved['ChannelId']!r}"
    assert _until(lambda: endpoint_id in _endpoint_ids(mp, other), "the other channel listing the id"), (
        "the re-created endpoint is missing from the other channel's listing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
