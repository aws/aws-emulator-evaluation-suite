"""multiview-output-to-a-non-v2-mediapackage-destination-refused."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multiview-output-to-a-non-v2-mediapackage-destination-refused"
GROUP = "cross-service"
SERVICES = ["medialive", "mediapackagev2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A multiview output must go to MediaPackage v2: the request naming the v2 channel by
    ChannelGroup and ChannelName is accepted, the same request naming it through the v1 ChannelId
    form is refused, no channel is made for it and the v2 channel is left as it was.

    Reference: https://docs.aws.amazon.com/medialive/latest/ug/dynamic-multiview-requirements.html
    """
    mp = ctx.client("mediapackagev2")
    ml = ctx.client("medialive")

    group = ctx.unique_name()
    mp.create_channel_group(ChannelGroupName=group, Tags={"check": CHECK})
    ctx.on_cleanup(_teardown(lambda: mp.delete_channel_group(ChannelGroupName=group),
                             "ResourceNotFoundException"))
    present = ctx.unique_name()
    held = mp.create_channel(ChannelGroupName=group, ChannelName=present, InputType="CMAF",
                             Tags={"check": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: mp.delete_channel(ChannelGroupName=group, ChannelName=present),
        "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:mediapackagev2:{re.escape(ctx.region)}:{ctx.account}:"
        rf"channelGroup/{re.escape(group)}/channel/{re.escape(present)}", held["Arn"]), (
        "CreateChannel returned an ARN not of the channelGroup/<group>/channel/<name> form"
    )
    assert mp.get_channel(ChannelGroupName=group, ChannelName=present)["Arn"] == held["Arn"], (
        "GetChannel of the held channel returned a different ARN than CreateChannel"
    )

    role_arn = _encoder_role(ctx, held["Arn"])
    input_id = _pull_input(ctx, ml, _empty_bucket(ctx))

    # Positive control: the same multiview request, its destination in the v2 form, is accepted.
    accepted_name = ctx.unique_name()
    v2_form = {"ChannelGroup": group, "ChannelName": present}
    accepted = _create(ctx, ml, _channel_request(accepted_name, role_arn, input_id, v2_form))
    assert re.fullmatch(r"\d+", accepted["Id"]), "CreateChannel returned a non-numeric channel Id"
    assert re.fullmatch(
        rf"arn:[^:]+:medialive:{re.escape(ctx.region)}:{ctx.account}:channel:{accepted['Id']}",
        accepted["Arn"]), "CreateChannel returned an ARN not of the channel:<id> form"
    state = _settle(ml, accepted["Id"], {"IDLE", "CREATE_FAILED"}, 240.0)
    assert state == "IDLE", f"the v2-form multiview channel settled {state!r}, not IDLE"
    described = ml.describe_channel(ChannelId=accepted["Id"])
    sent = [{k: d.get(k) for k in ("ChannelGroup", "ChannelName")}
            for d in described["Destinations"][0]["MediaPackageSettings"]]
    assert sent == [v2_form], f"the accepted channel's destination reads back as {sent!r}"

    # The one change: the same v2 channel named through the v1 ChannelId form.
    refused_name = ctx.unique_name()
    request = _channel_request(refused_name, role_arn, input_id, {"ChannelId": present})
    try:
        made = _create(ctx, ml, request)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"].get("Message", "")
    else:
        raise AssertionError(f"expected CreateChannel to be refused, but it made {made['Id']!r}")
    assert code == "UnprocessableEntityException", (
        f"CreateChannel of a multiview output to a v1 destination answered {code!r}: {message!r}"
    )
    expected = ("outputGroups[0].outputs[0].outputSettings MediaPackage V2 output settings "
                "cannot be used with a MediaPackage V1 destination.")
    assert message == expected, f"CreateChannel refusal message was {message!r}"

    listed = [c["Name"] for page in ml.get_paginator("list_channels").paginate()
              for c in page.get("Channels", [])]
    assert accepted_name in listed, "the accepted channel does not appear in ListChannels"
    assert refused_name not in listed, "the refused channel appears in ListChannels"
    after = mp.get_channel(ChannelGroupName=group, ChannelName=present)
    assert after["ETag"] == held["ETag"], "the group's held channel changed after the refusal"
    names = [c["ChannelName"] for c in mp.list_channels(ChannelGroupName=group)["Items"]]
    assert names == [present], f"the channel group lists {names!r}, not only its held channel"


def _channel_request(name: str, role_arn: str, input_id: str, destination: dict) -> dict:
    return {
        "Name": name,
        "ChannelClass": "SINGLE_PIPELINE",
        "RoleArn": role_arn,
        "InputAttachments": [{"InputAttachmentName": "src", "InputId": input_id}],
        "InputSpecification": {"Codec": "AVC", "Resolution": "SD",
                               "MaximumBitrate": "MAX_10_MBPS"},
        "Destinations": [{"Id": "pkg", "MediaPackageSettings": [destination]}],
        "EncoderSettings": {
            "TimecodeConfig": {"Source": "SYSTEMCLOCK"},
            "AudioDescriptions": [{
                "Name": "a1", "AudioSelectorName": "default",
                "CodecSettings": {"AacSettings": {"Bitrate": 64000.0, "SampleRate": 48000.0,
                                                   "CodingMode": "CODING_MODE_2_0"}}}],
            "VideoDescriptions": [{
                "Name": "v1", "Width": 640, "Height": 352,
                "CodecSettings": {"H264Settings": {
                    "RateControlMode": "CBR", "Bitrate": 300000,
                    "FramerateControl": "SPECIFIED", "FramerateNumerator": 30,
                    "FramerateDenominator": 1, "GopSize": 2.0, "GopSizeUnits": "SECONDS",
                    "ParControl": "SPECIFIED", "ParNumerator": 1, "ParDenominator": 1,
                    "SceneChangeDetect": "DISABLED"}}}],
            "OutputGroups": [{
                "Name": "pkg",
                "OutputGroupSettings": {"MediaPackageGroupSettings": {
                    "Destination": {"DestinationRefId": "pkg"}}},
                "Outputs": [
                    {"OutputName": "v1", "VideoDescriptionName": "v1",
                     "OutputSettings": {"MediaPackageOutputSettings": {
                         "MediaPackageV2DestinationSettings": {
                             "OutputUsage": ["MULTIVIEW_EQUAL_SIZE_VIEW"]}}}},
                    {"OutputName": "a1", "AudioDescriptionNames": ["a1"],
                     "OutputSettings": {"MediaPackageOutputSettings": {}}},
                ]}],
        },
        "Tags": {"check": CHECK},
    }


def _create(ctx, ml, request: dict) -> dict:
    """CreateChannel, registering the channel's deletion at once; retried only while the
    refusal is about the just-created role not yet being assumable."""
    for attempt in range(8):
        try:
            made = ml.create_channel(**request)["Channel"]
        except ClientError as exc:
            if attempt < 7 and "role" in exc.response["Error"].get("Message", "").lower():
                time.sleep(min(2 ** attempt, 15))
                continue
            raise
        ctx.on_cleanup(_teardown(lambda c=made["Id"]: _gone_channel(ml, c), "NotFoundException"))
        return made
    raise AssertionError("CreateChannel was never answered")


def _settle(ml, channel_id: str, terminal: set, cap_s: float) -> str:
    deadline = time.monotonic() + cap_s
    while True:
        state = ml.describe_channel(ChannelId=channel_id)["State"]
        if state in terminal or time.monotonic() > deadline:
            return state
        time.sleep(2)


def _gone_channel(ml, channel_id: str) -> None:
    deadline = time.monotonic() + 300.0
    asked = False
    while True:
        state = ml.describe_channel(ChannelId=channel_id)["State"]
        if state == "DELETED":
            return
        if state in ("IDLE", "CREATE_FAILED") and not asked:
            ml.delete_channel(ChannelId=channel_id)
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"channel {channel_id} still {state!r} at the end of its teardown")
        time.sleep(2)


def _encoder_role(ctx, packager_arn: str) -> str:
    """A role MediaLive can assume, allowed to push into the group's v2 channel."""
    iam = ctx.client("iam")
    name = ctx.unique_name()
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "medialive.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "check", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    push = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["mediapackagev2:PutObject", "mediapackagev2:GetChannel"],
        "Resource": packager_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="push", PolicyDocument=json.dumps(push))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="push"),
                             "NoSuchEntity"))
    return arn


def _empty_bucket(ctx) -> str:
    """The check's own empty bucket, so the input names nothing outside the check."""
    s3 = ctx.client("s3")
    name = ctx.unique_name()
    args = {"Bucket": name}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    return name


def _pull_input(ctx, ml, bucket: str) -> str:
    """A pull input on the check's bucket; no channel is started, so none reads it."""
    made = ml.create_input(
        Name=ctx.unique_name(), Type="MP4_FILE",
        Sources=[{"Url": f"s3://{bucket}/clip.mp4"}], Tags={"check": CHECK},
    )["Input"]
    assert re.fullmatch(r"\d+", made["Id"]), "CreateInput returned a non-numeric input Id"
    ctx.on_cleanup(_teardown(lambda i=made["Id"]: _gone_input(ml, i), "NotFoundException"))
    return made["Id"]


def _gone_input(ml, input_id: str) -> None:
    deadline = time.monotonic() + 180.0
    asked = False
    while True:
        state = ml.describe_input(InputId=input_id)["State"]
        if state == "DELETED":
            return
        if state == "DETACHED" and not asked:
            ml.delete_input(InputId=input_id)
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"input {input_id} still {state!r} at the end of its teardown")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
