"""delete-source-location-holding-vod-source-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-source-location-holding-vod-source-rejected"
GROUP = "source-location"
SERVICES = ["mediatailor"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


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


def _gone(ctx, fn):
    """(code, message) ``fn`` raises once a delete has reached it, polled within a bounded wait."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        try:
            answer = fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable after its delete: {answer!r}")
        time.sleep(2)


def _vod_names(ctx, mt, location: str, want: set) -> set:
    """VOD source names under ``location``, paged to the end, polled until they equal ``want``."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        names = set()
        for page in mt.get_paginator("list_vod_sources").paginate(SourceLocationName=location):
            names.update(item["VodSourceName"] for item in page.get("Items", []))
        if names == want or time.monotonic() > deadline:
            return names
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteSourceLocation is refused with BadRequestException while a VOD source sits under it,
    leaving both readable; once the VOD source is deleted the same delete succeeds.
    """
    mt = ctx.client("mediatailor")
    location = ctx.unique_name("sim2real-mt-srcloc-")
    vod = ctx.unique_name("sim2real-mt-vod-")

    mt.create_source_location(
        SourceLocationName=location,
        HttpConfiguration={"BaseUrl": "https://example.com"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda n=location: mt.delete_source_location(SourceLocationName=n),
                             "NotFoundException"))
    mt.create_vod_source(
        SourceLocationName=location, VodSourceName=vod,
        HttpPackageConfigurations=[{"Path": "/vod/index.m3u8", "SourceGroup": "hls", "Type": "HLS"}],
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda n=location, v=vod: mt.delete_vod_source(SourceLocationName=n, VodSourceName=v),
        "NotFoundException"))

    code, message = _refusal(lambda: mt.delete_source_location(SourceLocationName=location))
    assert code == "BadRequestException", f"deleting a non-empty source location gave {code}: {message!r}"
    assert message == (
        f"SourceLocation: {location} delete failed. There is at least one Vod-source referring "
        "this SourceLocation. Please delete any such Vod-sources and try again."
    ), f"unexpected refusal message {message!r}"

    kept = mt.describe_source_location(SourceLocationName=location)
    assert kept.get("SourceLocationName") == location, f"the source location read back as {kept!r}"
    assert kept.get("HttpConfiguration", {}).get("BaseUrl") == "https://example.com", (
        f"the refused delete changed HttpConfiguration to {kept.get('HttpConfiguration')!r}"
    )
    held = _vod_names(ctx, mt, location, {vod})
    assert held == {vod}, f"after the refused delete ListVodSources held {sorted(held)!r}"

    mt.delete_vod_source(SourceLocationName=location, VodSourceName=vod)
    vod_code, vod_message = _gone(
        ctx, lambda: mt.describe_vod_source(SourceLocationName=location, VodSourceName=vod))
    assert vod_code == "NotFoundException", (
        f"reading the deleted VOD source gave {vod_code}: {vod_message!r}"
    )
    assert vod_message == (
        "Your request can't be completed because the specified VodSource does not exist for "
        f"SourceLocation: {location}. Create a VodSource with this name or correct the name and "
        "resubmit your request."
    ), f"unexpected not-found message {vod_message!r}"
    emptied = _vod_names(ctx, mt, location, set())
    assert emptied == set(), f"ListVodSources still held {sorted(emptied)!r} after the delete"

    mt.delete_source_location(SourceLocationName=location)
    loc_code, loc_message = _gone(
        ctx, lambda: mt.describe_source_location(SourceLocationName=location))
    assert loc_code == "NotFoundException", (
        f"reading the deleted source location gave {loc_code}: {loc_message!r}"
    )
    assert loc_message == "The specified source-location doesn't exist.", f"unexpected not-found message {loc_message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
