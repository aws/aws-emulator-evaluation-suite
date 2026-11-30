"""channel-encoder-settings-round-trip-every-declared-value."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "channel-encoder-settings-round-trip-every-declared-value"
GROUP = "config-round-trip"
SERVICES = ["medialive"]

#: Top-level EncoderSettings blocks the trajectory does not declare. Real AWS leaves each ABSENT
#: (measured) rather than materialising a default block, and an emulator that fills them in has
#: changed what a later UpdateChannel would send back.
_OMITTED_BLOCKS = ("AvailBlanking", "AvailConfiguration", "BlackoutSlate", "FeatureActivations",
                   "GlobalConfiguration", "NielsenConfiguration", "ThumbnailConfiguration")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every leaf of an ~80-field EncoderSettings tree — AAC, H.264, HLS group and M3U8 settings —
    survives CreateChannel verbatim: nothing declared changes, any field the service adds is an
    empty list, and the undeclared top-level blocks stay absent.
    """
    role = _role(ctx)
    sg = _security_group(ctx, ["0.0.0.0/0"], tags={"sim2real": CHECK})
    inp = _rtmp_input(ctx, sg["Id"])
    ch = _create_channel(ctx, **_channel_kwargs(ctx, role, inp["Id"]))
    got = _settle(ctx, ch["Id"])
    assert got["State"] == "IDLE", f"the channel settled in {got['State']!r}, not IDLE"

    described = got["EncoderSettings"]
    changed = _diff(_ENCODER_SETTINGS, described, "")
    assert changed == [], f"declared encoder fields did not survive: {changed[:10]!r}"
    added = _added(_ENCODER_SETTINGS, described, "")
    nonempty = [(p, v) for p, v in added if v != []]
    assert nonempty == [], f"the service added non-empty fields the caller never declared: {nonempty!r}"
    present = [b for b in _OMITTED_BLOCKS if b in described]
    assert present == [], f"undeclared blocks materialised on Describe: {present!r}"


def _diff(want, got, path):
    """Paths whose DECLARED value differs (or vanished) in got."""
    if isinstance(want, dict):
        if not isinstance(got, dict):
            return [(path, want, got)]
        out = []
        for k, v in want.items():
            out += [(f"{path}/{k}", v, None)] if k not in got else _diff(v, got[k], f"{path}/{k}")
        return out
    if isinstance(want, list):
        if not isinstance(got, list) or len(got) != len(want):
            return [(path, want, got)]
        return [d for i, (a, b) in enumerate(zip(want, got)) for d in _diff(a, b, f"{path}[{i}]")]
    return [] if want == got else [(path, want, got)]


def _added(want, got, path):
    """(path, value) for every key present in got and absent from want."""
    if isinstance(want, dict) and isinstance(got, dict):
        out = [(f"{path}/{k}", v) for k, v in got.items() if k not in want]
        for k in want:
            if k in got:
                out += _added(want[k], got[k], f"{path}/{k}")
        return out
    if isinstance(want, list) and isinstance(got, list):
        return [a for i, (x, y) in enumerate(zip(want, got)) for a in _added(x, y, f"{path}[{i}]")]
    return []


#: Every poll here is bounded. A MediaLive channel reaches IDLE in ~15-30 s and DELETED in ~5-15 s;
#: sized generously against throttling, never asserted as a duration.
_CHANNEL_DEADLINE_S = 420
#: A freshly created IAM role is refused by CreateChannel ("Make sure the role ... exists") for a
#: short propagation window: a real IAM-propagation delay, not the behavior under test.
_ROLE_DEADLINE_S = 180
_TEARDOWN_DEADLINE_S = 300

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "medialive.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _poll(probe, done, *, deadline_s, interval_s=2.0, what="condition"):
    """probe() until done(result); return the result, or fail naming the last observation."""
    deadline = time.monotonic() + deadline_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {deadline_s}s; last saw {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, list]:
    """(error code, ValidationErrors) fn() raises. RAISES when the call succeeds: an emulator
    accepting what real AWS refuses is the signal."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], list(exc.response.get("ValidationErrors") or [])
    raise AssertionError(f"the call succeeded; real AWS refuses it. Response: {resp!r}")


def _role(ctx, trusted: str = "medialive.amazonaws.com") -> str:
    """A role trusting `trusted`; deleted (policies detached first) on cleanup. Returns its ARN."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ml-role-")
    doc = json.loads(json.dumps(_TRUST))
    doc["Statement"][0]["Principal"]["Service"] = trusted
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _drop() -> None:
        try:
            for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
                iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop)
    return arn


def _delete_until_gone(what: str, delete, describe) -> None:
    """Delete, retrying ConflictException (a dependent is still being torn down) to a deadline,
    then wait until describe() reports DELETED; raises on any other failure or on timeout."""
    deadline = time.monotonic() + _TEARDOWN_DEADLINE_S
    while True:
        try:
            delete()
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException":
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(f"{what}: still {code} after {_TEARDOWN_DEADLINE_S}s") from exc
        time.sleep(3)
    while True:
        try:
            state = describe()["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if state == "DELETED":
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never reached DELETED; last saw {state!r}")
        time.sleep(2)


def _security_group(ctx, cidrs, tags=None) -> dict:
    ml = ctx.client("medialive")
    kwargs = {"WhitelistRules": [{"Cidr": c} for c in cidrs]}
    if tags:
        kwargs["Tags"] = tags
    sg = ml.create_input_security_group(**kwargs)["SecurityGroup"]
    ctx.on_cleanup(lambda: _delete_until_gone(
        f"input security group {sg['Id']}",
        lambda: ml.delete_input_security_group(InputSecurityGroupId=sg["Id"]),
        lambda: ml.describe_input_security_group(InputSecurityGroupId=sg["Id"])))
    return sg


def _track_input(ctx, inp: dict) -> dict:
    ml = ctx.client("medialive")
    ctx.on_cleanup(lambda: _delete_until_gone(
        f"input {inp['Id']}",
        lambda: ml.delete_input(InputId=inp["Id"]),
        lambda: ml.describe_input(InputId=inp["Id"])))
    return inp


def _rtmp_input(ctx, sg_id: str, streams=("live/stream1", "live/stream2")) -> dict:
    inp = ctx.client("medialive").create_input(
        Name=ctx.unique_name("sim2real-ml-in-"), Type="RTMP_PUSH",
        Destinations=[{"StreamName": s} for s in streams], InputSecurityGroups=[sg_id],
        Tags={"sim2real": CHECK})["Input"]
    return _track_input(ctx, inp)


def _pull_input(ctx, n: int = 1) -> dict:
    """A URL_PULL input: no security group, and its own (much larger) quota than push inputs."""
    inp = ctx.client("medialive").create_input(
        Name=ctx.unique_name("sim2real-ml-pull-"), Type="URL_PULL",
        Sources=[{"Url": f"https://example.com/sim2real/{i}/index.m3u8"} for i in range(n)])["Input"]
    return _track_input(ctx, inp)


def _attachment(input_id: str, name: str = "sim2real-attachment") -> list:
    return [{"InputId": input_id, "InputAttachmentName": name,
             "InputSettings": json.loads(json.dumps(_INPUT_SETTINGS))}]


def _destinations(bucket: str, n: int) -> list:
    return [{"Id": "destination1",
             "Settings": [{"Url": f"s3://{bucket}/stream{i + 1}/index"} for i in range(n)]}]


def _channel_kwargs(ctx, role_arn: str, input_id: str, channel_class: str = "STANDARD") -> dict:
    n = 2 if channel_class == "STANDARD" else 1
    return {
        "Name": ctx.unique_name("sim2real-ml-ch-"),
        "RoleArn": role_arn,
        "ChannelClass": channel_class,
        "InputAttachments": _attachment(input_id),
        "Destinations": _destinations(ctx.unique_name("sim2real-ml-out-"), n),
        "EncoderSettings": json.loads(json.dumps(_ENCODER_SETTINGS)),
        "Tags": {"sim2real": CHECK},
    }


def _create_channel(ctx, **kwargs) -> dict:
    """CreateChannel, retrying ONLY the fresh-role refusal, then registering the delete.

    The refusal is UnprocessableEntityException with a `roleArn` ValidationError; it is a real
    IAM-propagation window, not the behavior under test, so it is retried to a deadline. Every
    other error propagates. The channel is NEVER started: an IDLE channel does not bill.
    """
    ml = ctx.client("medialive")
    deadline = time.monotonic() + _ROLE_DEADLINE_S
    while True:
        try:
            ch = ml.create_channel(**kwargs)["Channel"]
            break
        except ClientError as exc:
            paths = [v.get("ElementPath") for v in exc.response.get("ValidationErrors") or []]
            if (exc.response["Error"]["Code"] == "UnprocessableEntityException"
                    and paths == ["roleArn"] and time.monotonic() < deadline):
                time.sleep(3)
                continue
            raise
    ctx.on_cleanup(lambda: _delete_until_gone(
        f"channel {ch['Id']}",
        lambda: ml.delete_channel(ChannelId=ch["Id"]),
        lambda: ml.describe_channel(ChannelId=ch["Id"])))
    return ch


def _settle(ctx, channel_id: str) -> dict:
    """Poll the channel out of CREATING/UPDATING and return the settled describe."""
    ml = ctx.client("medialive")
    return _poll(lambda: ml.describe_channel(ChannelId=channel_id),
                 lambda d: d["State"] not in ("CREATING", "UPDATING"),
                 deadline_s=_CHANNEL_DEADLINE_S, what=f"channel {channel_id} settled")


def _delete_channel(ctx, channel_id: str) -> dict:
    """The graded happy-path delete: issue it, poll to DELETED, return the final describe."""
    ml = ctx.client("medialive")
    ml.delete_channel(ChannelId=channel_id)
    return _poll(lambda: ml.describe_channel(ChannelId=channel_id),
                 lambda d: d["State"] not in ("DELETING",),
                 deadline_s=_CHANNEL_DEADLINE_S, what=f"channel {channel_id} deleted")


def _all(ctx, op: str, key: str) -> list:
    """Every item of a paginated MediaLive List*. The account is shared; page one is not the answer."""
    out = []
    for page in ctx.client("medialive").get_paginator(op).paginate():
        out.extend(page.get(key) or [])
    return out


#: The input attachment settings and encoder settings the channel is created with,
#: as Python literals.
_INPUT_SETTINGS = {
    "SourceEndBehavior": "CONTINUE", "InputFilter": "AUTO", "FilterStrength": 1,
    "DeblockFilter": "DISABLED", "DenoiseFilter": "DISABLED", "AudioSelectors": [],
    "CaptionSelectors": [],
}
_ENCODER_SETTINGS = {
    "AudioDescriptions": [
        {
            "AudioSelectorName": "Default",
            "CodecSettings": {
                "AacSettings": {
                    "Bitrate": 192000,
                    "CodingMode": "CODING_MODE_2_0",
                    "InputType": "NORMAL",
                    "Profile": "LC",
                    "RateControlMode": "CBR",
                    "RawFormat": "NONE",
                    "SampleRate": 48000,
                    "Spec": "MPEG4"
                }
            },
            "Name": "audio_1"
        }
    ],
    "OutputGroups": [
        {
            "Name": "HLS_Group",
            "OutputGroupSettings": {
                "HlsGroupSettings": {
                    "Destination": {
                        "DestinationRefId": "destination1"
                    },
                    "HlsCdnSettings": {
                        "HlsBasicPutSettings": {
                            "ConnectionRetryInterval": 30,
                            "FilecacheDuration": 300,
                            "NumRetries": 5,
                            "RestartDelay": 15
                        }
                    },
                    "InputLossAction": "EMIT_OUTPUT",
                    "ManifestCompression": "NONE",
                    "ManifestDurationFormat": "FLOATING_POINT",
                    "Mode": "LIVE",
                    "OutputSelection": "MANIFESTS_AND_SEGMENTS",
                    "ProgramDateTime": "EXCLUDE",
                    "SegmentLength": 6,
                    "StreamInfResolution": "INCLUDE",
                    "TimedMetadataId3Frame": "PRIV",
                    "TimedMetadataId3Period": 10,
                    "TsFileMode": "SEGMENTED_FILES"
                }
            },
            "Outputs": [
                {
                    "AudioDescriptionNames": [
                        "audio_1"
                    ],
                    "OutputName": "output_1",
                    "OutputSettings": {
                        "HlsOutputSettings": {
                            "HlsSettings": {
                                "StandardHlsSettings": {
                                    "AudioRenditionSets": "program_audio",
                                    "M3u8Settings": {
                                        "AudioFramesPerPes": 4,
                                        "AudioPids": "492-498",
                                        "EcmPid": "8182",
                                        "PcrControl": "PCR_EVERY_PES_PACKET",
                                        "PmtPid": "480",
                                        "ProgramNum": 1,
                                        "Scte35Pid": "500",
                                        "Scte35Behavior": "NO_PASSTHROUGH",
                                        "TimedMetadataBehavior": "NO_PASSTHROUGH",
                                        "TimedMetadataPid": "502",
                                        "VideoPid": "481"
                                    }
                                }
                            },
                            "NameModifier": "_1"
                        }
                    },
                    "VideoDescriptionName": "video_1"
                }
            ]
        }
    ],
    "TimecodeConfig": {
        "Source": "EMBEDDED"
    },
    "VideoDescriptions": [
        {
            "CodecSettings": {
                "H264Settings": {
                    "AdaptiveQuantization": "HIGH",
                    "AfdSignaling": "NONE",
                    "Bitrate": 5000000,
                    "ColorMetadata": "INSERT",
                    "EntropyEncoding": "CABAC",
                    "FlickerAq": "ENABLED",
                    "FramerateControl": "INITIALIZE_FROM_SOURCE",
                    "GopBReference": "ENABLED",
                    "GopClosedCadence": 1,
                    "GopNumBFrames": 2,
                    "GopSize": 90,
                    "GopSizeUnits": "FRAMES",
                    "Level": "H264_LEVEL_AUTO",
                    "LookAheadRateControl": "HIGH",
                    "NumRefFrames": 1,
                    "ParControl": "INITIALIZE_FROM_SOURCE",
                    "Profile": "HIGH",
                    "RateControlMode": "CBR",
                    "ScanType": "PROGRESSIVE",
                    "SceneChangeDetect": "ENABLED",
                    "SpatialAq": "ENABLED",
                    "SubgopLength": "FIXED",
                    "Syntax": "DEFAULT",
                    "TemporalAq": "ENABLED",
                    "TimecodeInsertion": "DISABLED"
                }
            },
            "Height": 1080,
            "Name": "video_1",
            "RespondToAfd": "NONE",
            "ScalingBehavior": "DEFAULT",
            "Sharpness": 50,
            "Width": 1920
        }
    ]
}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
