"""playback-configuration-insertion-mode-defaults-to-stitched-only."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "playback-configuration-insertion-mode-defaults-to-stitched-only"
GROUP = "playback-configuration"
SERVICES = ["mediatailor"]

_ORIGIN = "https://example.com/content"
_ADS = "https://example.com/vast"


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


def _listed_mode(ctx, mt, name: str):
    """The InsertionMode ListPlaybackConfigurations reports for ``name``, once it is listed."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        found = []
        for page in mt.get_paginator("list_playback_configurations").paginate():
            found.extend(item for item in page.get("Items", []) if item.get("Name") == name)
        if found or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert len(found) == 1, f"ListPlaybackConfigurations held {len(found)} entries named {name!r}"
    return found[0].get("InsertionMode")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A playback configuration put without InsertionMode reads back STITCHED_ONLY, and a later put
    that omits it again replaces an explicit PLAYER_SELECT with that default.
    """
    mt = ctx.client("mediatailor")
    name = ctx.unique_name("sim2real-mt-insmode-")

    put = mt.put_playback_configuration(
        Name=name, VideoContentSourceUrl=_ORIGIN, AdDecisionServerUrl=_ADS,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda n=name: mt.delete_playback_configuration(Name=n),
                             "NotFoundException"))
    assert put.get("InsertionMode") == "STITCHED_ONLY", (
        f"PutPlaybackConfiguration without InsertionMode answered {put.get('InsertionMode')!r}"
    )

    got = mt.get_playback_configuration(Name=name)
    assert got.get("InsertionMode") == "STITCHED_ONLY", (
        f"GetPlaybackConfiguration read InsertionMode {got.get('InsertionMode')!r}"
    )
    listed = _listed_mode(ctx, mt, name)
    assert listed == "STITCHED_ONLY", f"ListPlaybackConfigurations read InsertionMode {listed!r}"

    mt.put_playback_configuration(
        Name=name, VideoContentSourceUrl=_ORIGIN, AdDecisionServerUrl=_ADS,
        InsertionMode="PLAYER_SELECT", Tags={"sim2real": CHECK},
    )
    selected = mt.get_playback_configuration(Name=name).get("InsertionMode")
    assert selected == "PLAYER_SELECT", f"after a PLAYER_SELECT put, InsertionMode was {selected!r}"

    mt.put_playback_configuration(
        Name=name, VideoContentSourceUrl=_ORIGIN, AdDecisionServerUrl=_ADS,
        Tags={"sim2real": CHECK},
    )
    reverted = mt.get_playback_configuration(Name=name)
    assert reverted.get("InsertionMode") == "STITCHED_ONLY", (
        f"a put omitting InsertionMode left it {reverted.get('InsertionMode')!r}"
    )
    assert reverted.get("VideoContentSourceUrl") == _ORIGIN, (
        f"the origin read back as {reverted.get('VideoContentSourceUrl')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
