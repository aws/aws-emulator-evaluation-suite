"""send-data-to-unknown-wireless-device-rejected."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-data-to-unknown-wireless-device-rejected"
GROUP = "downlink-queue"
SERVICES = ["iotwireless"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "iotwireless.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _ignore_missing(undo, *codes: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _queue(iotw, device_id: str) -> list[dict]:
    """Every queued downlink for the device, following NextToken."""
    held: list[dict] = []
    token = None
    while True:
        kwargs = {"Id": device_id, "WirelessDeviceType": "LoRaWAN"}
        if token:
            kwargs["NextToken"] = token
        page = iotw.list_queued_messages(**kwargs)
        held.extend(page.get("DownlinkQueueMessagesList", []))
        token = page.get("NextToken")
        if not token:
            return held


def _queue_until(iotw, device_id: str, want_ids: list[str], budget_s: float = 90.0) -> list[dict]:
    """Poll the queue until its MessageIds equal ``want_ids``; the queue is read eventually, and a
    queue that never settles there fails the wait."""
    deadline = time.monotonic() + budget_s
    while True:
        held = _queue(iotw, device_id)
        ids = [m.get("MessageId") for m in held]
        if ids == want_ids:
            return held
        if time.monotonic() > deadline:
            raise AssertionError(
                f"timed out after {budget_s:.0f} s waiting for the downlink queue to hold "
                f"{want_ids!r}; it last held {ids!r}"
            )
        time.sleep(2)


def _primer_listed(iotw, device_id: str, primer: str, budget_s: float) -> bool:
    """Whether the primer downlink shows in the queue within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while primer not in [m.get("MessageId") for m in _queue(iotw, device_id)]:
        if time.monotonic() > deadline:
            return False
        time.sleep(2)
    return True


def _await_queueing(iotw, device_id: str, attempts: int = 8) -> None:
    """Send a primer downlink until the queue shows it, then clear it: a new device can accept a
    send before its queue keeps one."""
    for attempt in range(attempts):
        primer = iotw.send_data_to_wireless_device(
            Id=device_id, TransmitMode=0, PayloadData="AA==",
            WirelessMetadata={"LoRaWAN": {"FPort": 1}},
        )["MessageId"]
        if _primer_listed(iotw, device_id, primer, budget_s=10.0 * (attempt + 1)):
            iotw.delete_queued_messages(Id=device_id, MessageId="*", WirelessDeviceType="LoRaWAN")
            left = _queue_until(iotw, device_id, [])
            assert not left, f"clearing the primer left {left!r} in the queue"
            return
    raise AssertionError(f"no primer downlink appeared in the device queue after {attempts} sends")


def _abp_device(ctx, iotw) -> str:
    """A LoRaWAN ABP device (session keys preset, no join) with its own profiles and destination."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-iotw-sdu-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))

    destination = ctx.unique_name("sim2real-behav-iotw-sdu-dest-")
    iotw.create_destination(
        Name=destination, ExpressionType="RuleName", Expression="sim2real_sdu_uplinks",
        RoleArn=role_arn, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: iotw.delete_destination(Name=destination))

    profile_id = iotw.create_device_profile(
        Name=ctx.unique_name("sim2real-behav-iotw-sdu-dp-"),
        LoRaWAN={"MacVersion": "1.0.3", "SupportsJoin": False, "SupportsClassC": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Id"]
    ctx.on_cleanup(lambda: iotw.delete_device_profile(Id=profile_id))

    service_id = iotw.create_service_profile(
        Name=ctx.unique_name("sim2real-behav-iotw-sdu-sp-"), LoRaWAN={},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Id"]
    ctx.on_cleanup(lambda: iotw.delete_service_profile(Id=service_id))

    device_id = iotw.create_wireless_device(
        Type="LoRaWAN",
        Name=ctx.unique_name("sim2real-behav-iotw-sdu-wd-"),
        DestinationName=destination,
        LoRaWAN={
            "DeviceProfileId": profile_id,
            "ServiceProfileId": service_id,
            "DevEui": secrets.token_hex(8),
            "AbpV1_0_x": {
                "DevAddr": secrets.token_hex(4),
                "SessionKeys": {"NwkSKey": secrets.token_hex(16), "AppSKey": secrets.token_hex(16)},
            },
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Id"]
    ctx.on_cleanup(_ignore_missing(lambda: iotw.delete_wireless_device(Id=device_id),
                                   "ResourceNotFoundException"))
    return device_id


def _gone(iotw, device_id: str, attempts: int = 15) -> tuple[str, str]:
    """Poll GetWirelessDevice until it refuses; returns that refusal."""
    for _ in range(attempts):
        try:
            iotw.get_wireless_device(Identifier=device_id, IdentifierType="WirelessDeviceId")
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        time.sleep(2)
    raise AssertionError(f"the deleted device was still readable after {attempts} reads")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A downlink addressed to a wireless device id that does not exist, or no longer exists, is
    refused as not found and lands in no queue, while the same send to a live device is queued.

    Reference: https://docs.aws.amazon.com/iot-wireless/latest/apireference/API_SendDataToWirelessDevice.html
    """
    iotw = ctx.client("iotwireless")
    device_id = _abp_device(ctx, iotw)
    _await_queueing(iotw, device_id)

    payload = {"TransmitMode": 0, "PayloadData": "q83v",
               "WirelessMetadata": {"LoRaWAN": {"FPort": 21}}}
    control = iotw.send_data_to_wireless_device(Id=device_id, **payload)["MessageId"]
    held = [m.get("MessageId") for m in _queue_until(iotw, device_id, [control])]
    assert held == [control], f"the control downlink should be the only one queued, got {held!r}"

    unknown = "00000000-0000-4000-8000-0000000000aa"
    got = _refusal(lambda: iotw.send_data_to_wireless_device(Id=unknown, **payload))
    assert got == ("ResourceNotFoundException", "Resource not found."), (
        f"a downlink to a device id that never existed should be refused as not found, got {got!r}"
    )
    listed = _refusal(lambda: iotw.list_queued_messages(Id=unknown))
    assert listed == ("ResourceNotFoundException", "resource not found"), (
        f"the unknown device should have no queue to read, got {listed!r}"
    )
    still = [m.get("MessageId") for m in _queue(iotw, device_id)]
    assert still == [control], f"the refused send must not reach another queue, live queue is {still!r}"

    iotw.delete_wireless_device(Id=device_id)
    gone = _gone(iotw, device_id)
    assert gone == ("ResourceNotFoundException", "WirelessDevice record not found"), (
        f"the deleted device should read as not found, got {gone!r}"
    )
    dead = _refusal(lambda: iotw.send_data_to_wireless_device(Id=device_id, **payload))
    assert dead == ("ResourceNotFoundException", "Resource not found."), (
        f"a downlink to the deleted device should be refused as not found, got {dead!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
