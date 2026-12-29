"""update-network-profile-ignores-uplink-jitter-above-2000."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-network-profile-ignores-uplink-jitter-above-2000"
GROUP = "network-profile"
SERVICES = ["devicefarm"]

_MAX_JITTER_MS = 2000


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stored_jitter(df, arn: str) -> int:
    return df.get_network_profile(arn=arn)["networkProfile"]["uplinkJitterMs"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateNetworkProfile stores an uplinkJitterMs within 0-2000 ms as sent, and answers an
    update above 2000 ms without error while keeping the jitter it already stored.

    Reference: https://docs.aws.amazon.com/devicefarm/latest/APIReference/API_UpdateNetworkProfile.html
    """
    df = ctx.client("devicefarm")
    project_arn = df.create_project(name=ctx.unique_name("sim2real-dfjit-proj-"))["project"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=project_arn: df.delete_project(arn=a), "NotFoundException"))

    profile_arn = df.create_network_profile(
        projectArn=project_arn, name=ctx.unique_name("sim2real-dfjit-"), type="PRIVATE",
        uplinkJitterMs=10,
    )["networkProfile"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=profile_arn: df.delete_network_profile(arn=a),
                             "NotFoundException"))

    below = _MAX_JITTER_MS - 1
    df.update_network_profile(arn=profile_arn, uplinkJitterMs=below)
    stored = _stored_jitter(df, profile_arn)
    assert stored == below, f"uplinkJitterMs {below} read back as {stored!r}"

    echoed = df.update_network_profile(arn=profile_arn, uplinkJitterMs=_MAX_JITTER_MS + 1)
    echoed_jitter = echoed["networkProfile"]["uplinkJitterMs"]
    assert echoed_jitter == below, (
        f"an update to {_MAX_JITTER_MS + 1} ms echoed uplinkJitterMs {echoed_jitter!r}, "
        f"expected the stored {below} kept"
    )
    stored = _stored_jitter(df, profile_arn)
    assert stored == below, (
        f"after an update to {_MAX_JITTER_MS + 1} ms the profile read back {stored!r}, "
        f"expected the earlier {below} kept rather than the value sent or a clamped maximum"
    )

    df.update_network_profile(arn=profile_arn, uplinkJitterMs=_MAX_JITTER_MS)
    stored = _stored_jitter(df, profile_arn)
    assert stored == _MAX_JITTER_MS, (
        f"uplinkJitterMs {_MAX_JITTER_MS}, the documented maximum, read back as {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
