"""send-data-to-unknown-multicast-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-data-to-unknown-multicast-group-rejected"
GROUP = "multicast-downlink"
SERVICES = ["iotwireless"]

_NOT_FOUND = ("Cannot complete the step because resource is not found, "
              "with resource type MulticastGroup, resource Id {}")


def _swallow_gone(undo):
    """Run ``undo``; a group that is already gone is fine, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _refused(fn) -> dict:
    """The parsed error body ``fn`` raises; an unexpected success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        body = {k: v for k, v in exc.response.items() if k not in ("Error", "ResponseMetadata")}
        return {"code": exc.response["Error"]["Code"], **body}
    raise AssertionError(f"the call should have been refused but returned {answer!r}")


def _until_missing(iotw, group_id: str, reads: int = 15) -> dict:
    """GetMulticastGroup until it refuses, returning that refusal."""
    for _ in range(reads):
        try:
            iotw.get_multicast_group(Id=group_id)
        except ClientError as exc:
            return {"code": exc.response["Error"]["Code"], "Message": exc.response.get("Message")}
        time.sleep(2)
    raise AssertionError(f"the deleted multicast group still read back after {reads} reads")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A multicast downlink to a group id that does not exist, or was deleted, is refused as not
    found naming that id, while the same downlink to a live group fails only on its session state.

    Reference: https://docs.aws.amazon.com/iot-wireless/latest/apireference/API_SendDataToMulticastGroup.html
    """
    iotw = ctx.client("iotwireless")
    group_id = iotw.create_multicast_group(
        Name=ctx.unique_name("sim2real-behav-iotw-mcsend-"),
        LoRaWAN={"RfRegion": "US915", "DlClass": "ClassC"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Id"]
    ctx.on_cleanup(_swallow_gone(lambda: iotw.delete_multicast_group(Id=group_id)))
    downlink = {"PayloadData": "3q2+7w==", "WirelessMetadata": {"LoRaWAN": {"FPort": 42}}}

    live = iotw.get_multicast_group(Id=group_id)
    assert (live.get("Id"), live.get("Status")) == (group_id, "Pending"), (
        f"a new group should read back by its own id as Pending, got {live.get('Id')!r}, "
        f"{live.get('Status')!r}"
    )
    neighbour = _refused(lambda: iotw.send_data_to_multicast_group(Id=group_id, **downlink))
    assert (neighbour["code"], neighbour.get("Message")) == (
        "ValidationException",
        "operation is not allowed in current sate. ResourceType: MulticastGroup, "
        f"ResourceId: {group_id}, state: Pending",
    ), f"the live group without a session should refuse on state, not existence: {neighbour!r}"

    unknown = "00000000-0000-4000-8000-0000000000bb"
    got = _refused(lambda: iotw.send_data_to_multicast_group(Id=unknown, **downlink))
    assert (got["code"], got.get("Message"), got.get("ResourceId"), got.get("ResourceType")) == (
        "ResourceNotFoundException", _NOT_FOUND.format(unknown), unknown, "MulticastGroup",
    ), f"a downlink to an unknown group should be refused as not found naming it, got {got!r}"

    iotw.delete_multicast_group(Id=group_id)
    gone = _until_missing(iotw, group_id)
    assert gone == {"code": "ResourceNotFoundException", "Message": _NOT_FOUND.format(group_id)}, (
        f"the deleted group should read as not found, got {gone!r}"
    )
    dead = _refused(lambda: iotw.send_data_to_multicast_group(Id=group_id, **downlink))
    assert (dead["code"], dead.get("Message"), dead.get("ResourceId"), dead.get("ResourceType")) == (
        "ResourceNotFoundException", _NOT_FOUND.format(group_id), group_id, "MulticastGroup",
    ), f"a downlink to the deleted group should be refused as not found naming it, got {dead!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
