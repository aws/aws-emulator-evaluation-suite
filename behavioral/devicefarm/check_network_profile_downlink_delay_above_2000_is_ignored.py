"""network-profile-downlink-delay-above-2000-is-ignored."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-profile-downlink-delay-above-2000-is-ignored"
GROUP = "network-profile"
SERVICES = ["devicefarm"]

_MAX_DELAY_MS = 2000
_START_DELAY_MS = 150
_NEW_UPLINK_MS = 300
_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delays(df, arn: str) -> tuple[int, int]:
    stored = df.get_network_profile(arn=arn)["networkProfile"]
    return stored["downlinkDelayMs"], stored["uplinkDelayMs"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateNetworkProfile accepts a downlinkDelayMs above its documented maximum of 2000 without
    storing it, applies an in-range member sent beside it, and stores 2000 itself as sent.
    """
    df = ctx.client("devicefarm")
    project_arn = df.create_project(name=ctx.unique_name("sim2real-df-npd-proj-"))["project"]["arn"]
    ctx.on_cleanup(_teardown(lambda: df.delete_project(arn=project_arn), "NotFoundException"))
    scope = rf"devicefarm:{re.escape(ctx.region)}:{ctx.account}"
    project = re.fullmatch(rf"arn:(aws[a-z-]*):{scope}:project:({_ID})", project_arn)
    assert project, f"CreateProject returned an ARN of an unexpected form ({len(project_arn)} chars)"
    partition, project_id = project.groups()

    profile_arn = df.create_network_profile(
        projectArn=project_arn, name=ctx.unique_name("sim2real-df-npd-"),
        downlinkDelayMs=_START_DELAY_MS, uplinkDelayMs=_START_DELAY_MS,
    )["networkProfile"]["arn"]
    ctx.on_cleanup(_teardown(lambda: df.delete_network_profile(arn=profile_arn), "NotFoundException"))
    assert re.fullmatch(
        rf"arn:{partition}:{scope}:networkprofile:{re.escape(project_id)}/{_ID}", profile_arn), (
        f"CreateNetworkProfile returned an ARN of an unexpected form ({len(profile_arn)} chars), "
        "expected the project's id followed by the profile's own"
    )
    assert _delays(df, profile_arn) == (_START_DELAY_MS, _START_DELAY_MS), (
        f"the new profile did not store both delays as {_START_DELAY_MS}"
    )

    over = _MAX_DELAY_MS + 1
    echoed = df.update_network_profile(
        arn=profile_arn, downlinkDelayMs=over, uplinkDelayMs=_NEW_UPLINK_MS,
    )["networkProfile"]
    assert (echoed["downlinkDelayMs"], echoed["uplinkDelayMs"]) == (_START_DELAY_MS, _NEW_UPLINK_MS), (
        f"an update to downlinkDelayMs={over}, uplinkDelayMs={_NEW_UPLINK_MS} echoed "
        f"({echoed['downlinkDelayMs']!r}, {echoed['uplinkDelayMs']!r}), "
        f"expected ({_START_DELAY_MS}, {_NEW_UPLINK_MS})"
    )
    stored = _delays(df, profile_arn)
    assert stored == (_START_DELAY_MS, _NEW_UPLINK_MS), (
        f"after that update the profile read back (downlink, uplink)={stored!r}, "
        f"expected ({_START_DELAY_MS}, {_NEW_UPLINK_MS})"
    )

    df.update_network_profile(arn=profile_arn, downlinkDelayMs=_MAX_DELAY_MS)
    stored = _delays(df, profile_arn)
    assert stored == (_MAX_DELAY_MS, _NEW_UPLINK_MS), (
        f"an update to downlinkDelayMs={_MAX_DELAY_MS} read back (downlink, uplink)={stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
