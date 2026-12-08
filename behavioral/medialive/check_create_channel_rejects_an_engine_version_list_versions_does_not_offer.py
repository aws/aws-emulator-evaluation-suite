"""create-channel-rejects-an-engine-version-list-versions-does-not-offer."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-rejects-an-engine-version-list-versions-does-not-offer"
GROUP = "engine-versions"
SERVICES = ["medialive"]

_NUMERIC = re.compile(r"^[0-9]+$")

_MEDIALIVE_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "medialive.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _encoder_settings() -> dict:
    """One H.264 video and one AAC audio stream into a single transport-stream archive."""
    return {
        "TimecodeConfig": {"Source": "SYSTEMCLOCK"},
        "VideoDescriptions": [{"Name": "vid", "CodecSettings": {"H264Settings": {}}}],
        "AudioDescriptions": [{
            "Name": "aud", "AudioSelectorName": "default",
            "CodecSettings": {"AacSettings": {}},
        }],
        "OutputGroups": [{
            "Name": "archive",
            "OutputGroupSettings": {
                "ArchiveGroupSettings": {"Destination": {"DestinationRefId": "store"}},
            },
            "Outputs": [{
                "OutputName": "ts",
                "VideoDescriptionName": "vid",
                "AudioDescriptionNames": ["aud"],
                "OutputSettings": {
                    "ArchiveOutputSettings": {"ContainerSettings": {"M2tsSettings": {}}},
                },
            }],
        }],
    }


def _channel_request(ctx, role_arn: str, input_id: str) -> dict:
    return {
        "Name": ctx.unique_name("sim2real-ml-eng-"),
        "RoleArn": role_arn,
        "InputAttachments": [{"InputId": input_id, "InputAttachmentName": "feed"}],
        "ChannelClass": "SINGLE_PIPELINE",
        "Destinations": [{
            "Id": "store",
            "Settings": [{"Url": f"s3://{ctx.unique_name('sim2real-ml-arc-')}/out/archive"}],
        }],
        "EncoderSettings": _encoder_settings(),
        "Tags": {"sim2real": CHECK},
    }


def _refusal(fn) -> tuple:
    """(code, message, ValidationErrors) of the refusal fn() raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response.get("ValidationErrors") or []
    raise AssertionError(f"the request was accepted, expected a refusal: {result!r}")


def _role_refused(exc: ClientError) -> bool:
    """A fresh role CreateChannel cannot yet see: refused on roleArn alone."""
    paths = [v.get("ElementPath") for v in exc.response.get("ValidationErrors") or []]
    return exc.response["Error"]["Code"] == "UnprocessableEntityException" and paths == ["roleArn"]


def _names_with(ml, name: str, budget_s: float) -> set:
    """Every channel name ListChannels returns, re-listed until it includes ``name``."""
    deadline = time.monotonic() + budget_s
    while True:
        names = {c["Name"] for page in ml.get_paginator("list_channels").paginate()
                 for c in page["Channels"]}
        if name in names:
            return names
        if time.monotonic() >= deadline:
            raise AssertionError(f"channel {name!r} not in ListChannels after {budget_s:.0f}s")
        time.sleep(2)


def _await_state(describe, leave: tuple, what: str, budget_s: float) -> str:
    """Poll describe() until its State is outside ``leave``; a not-found reads as DELETED."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = describe()["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
            return "DELETED"
        if state not in leave:
            return state
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} still {state!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_channel(ml, channel_id: str, budget_s: float) -> None:
    """Wait out CREATING or UPDATING, delete the channel, then wait until it reads DELETED."""
    describe = lambda: ml.describe_channel(ChannelId=channel_id)  # noqa: E731
    if _await_state(describe, ("CREATING", "UPDATING"), "channel", budget_s) == "DELETED":
        return
    try:
        ml.delete_channel(ChannelId=channel_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
        return
    _await_state(describe, ("IDLE", "DELETING"), "deleted channel", budget_s)


def _delete_input(ml, input_id: str, budget_s: float) -> None:
    """Delete the input once no channel holds it, then wait until it reads DELETED."""
    delay = 1.0
    for attempt in range(8):
        try:
            ml.delete_input(InputId=input_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            # A just-deleted channel can hold its input a little longer.
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    _await_state(lambda: ml.describe_input(InputId=input_id), ("DETACHED", "DELETING"),
                 "deleted input", budget_s)


def _drop_role(iam, name: str) -> None:
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateChannel refuses a ChannelEngineVersion that ListVersions does not offer, creates no
    channel for it, and accepts the same request without that member.
    """
    ml = ctx.client("medialive")
    iam = ctx.client("iam")

    offered = ml.list_versions()["Versions"]
    offered_ids = {v["Version"] for v in offered}
    unlisted = "0.0.0-unlisted"
    assert unlisted not in offered_ids, f"ListVersions offers {unlisted!r}"

    role_name = ctx.unique_name("sim2real-ml-eng-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_MEDIALIVE_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role_name))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", "role ARN has another shape"

    budget = max(60.0, min(300.0, ctx.time_left() / 3))
    feed = ml.create_input(
        Name=ctx.unique_name("sim2real-ml-eng-in-"), Type="URL_PULL",
        Sources=[{"Url": "https://example.com/live/index.m3u8"}],
        Tags={"sim2real": CHECK},
    )["Input"]
    ctx.on_cleanup(lambda iid=feed["Id"]: _delete_input(ml, iid, budget))
    assert _NUMERIC.match(feed["Id"]), f"input id {feed['Id']!r} is not numeric"

    control = _channel_request(ctx, role_arn, feed["Id"])
    deadline = time.monotonic() + budget
    while True:
        try:
            created = ml.create_channel(**control)["Channel"]
            break
        except ClientError as exc:
            if not _role_refused(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(2)
    ctx.on_cleanup(lambda cid=created["Id"]: _delete_channel(ml, cid, budget))
    assert _NUMERIC.match(created["Id"]), f"channel id {created['Id']!r} is not numeric"
    assert created["Arn"] == (
        f"arn:aws:medialive:{ctx.region}:{ctx.account}:channel:{created['Id']}"
    ), "the control channel's ARN does not end in its id"

    pinned = _channel_request(ctx, role_arn, feed["Id"])
    pinned["ChannelEngineVersion"] = {"Version": unlisted}

    def _pinned_create():
        accepted = ml.create_channel(**pinned)["Channel"]
        ctx.on_cleanup(lambda cid=accepted["Id"]: _delete_channel(ml, cid, budget))
        return accepted

    code, message, errors = _refusal(_pinned_create)
    message = message or ""
    assert code == "ConflictException", f"an unlisted engine version was refused with {code!r}"
    assert (
        message.startswith("Version key ")
        and message.endswith(" is invalid, expired, or doesn't exist.")
        and unlisted in message
    ), f"the refusal message {message!r} does not name the rejected version in its template"
    assert errors == [], f"the refusal carried ValidationErrors {errors!r}"
    names = _names_with(ml, control["Name"], budget)
    assert pinned["Name"] not in names, "the refused channel exists anyway"

    state = _await_state(lambda: ml.describe_channel(ChannelId=created["Id"]),
                         ("CREATING",), "control channel", budget)
    described = ml.describe_channel(ChannelId=created["Id"])
    assert (described["Id"], described["Name"]) == (created["Id"], control["Name"]), (
        f"the control channel describes as {described.get('Id')!r} {described.get('Name')!r}"
    )
    assert state not in ("CREATE_FAILED", "DELETING", "DELETED"), (
        f"the control channel settled as {state!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
