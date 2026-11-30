"""create-media-insights-pipeline-voice-analytics-without-transcribe-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-media-insights-pipeline-voice-analytics-without-transcribe-rejected"
GROUP = "errors"
SERVICES = ["chime-sdk-media-pipelines"]

_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_REFUSAL = "Voice Analytics without a Transcribe processor or a recording sink are not allowed"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _sink_stream(ctx) -> str:
    """A one-shard data stream the pipeline publishes insights to; returns its ARN."""
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-va-sink-")
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]


def _audio_stream(ctx) -> str:
    """A video stream standing in for one call's audio source; returns its ARN."""
    kvs = ctx.client("kinesisvideo")
    name = ctx.unique_name("sim2real-va-audio-")
    arn = kvs.create_stream(StreamName=name, DataRetentionInHours=1, Tags={"sim2real": CHECK})[
        "StreamARN"
    ]
    ctx.on_cleanup(
        _teardown(lambda: kvs.delete_stream(StreamARN=arn), "ResourceNotFoundException")
    )
    return arn


def _access_role(ctx, sink_arn: str) -> str:
    """The role media pipelines assume to read the audio and write insights."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-va-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "mediapipelines.chime.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["kinesis:PutRecord", "kinesis:PutRecords", "kinesis:DescribeStream"],
                "Resource": sink_arn,
            },
            {
                "Effect": "Allow",
                "Action": [
                    "kinesisvideo:GetDataEndpoint",
                    "kinesisvideo:GetMedia",
                    "kinesisvideo:DescribeStream",
                    "transcribe:StartStreamTranscription",
                ],
                "Resource": "*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="pipeline-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="pipeline-access"),
            "NoSuchEntity",
        )
    )
    return arn


def _configuration(ctx, chime, role_arn: str, elements: list) -> str:
    """Create a pipeline configuration, retrying while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-va-cfg-")
    for attempt in range(8):
        try:
            arn = chime.create_media_insights_pipeline_configuration(
                MediaInsightsPipelineConfigurationName=name,
                ResourceAccessRoleArn=role_arn,
                Elements=elements,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["MediaInsightsPipelineConfiguration"]["MediaInsightsPipelineConfigurationArn"]
            break
        except ClientError as exc:
            # IAM propagation: the service cannot assume a role created moments ago.
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 7:
                raise
            time.sleep(min(2 * 2**attempt, 16))
    ctx.on_cleanup(
        _teardown(
            lambda: chime.delete_media_insights_pipeline_configuration(Identifier=arn),
            "NotFoundException",
        )
    )
    return arn


def _delete_pipeline(ctx, chime, pipeline_id: str) -> None:
    """Delete a pipeline and wait, within the check's remaining budget, until a read no longer
    finds it; the wait is not graded, and a pipeline still readable raises."""
    try:
        chime.delete_media_pipeline(MediaPipelineId=pipeline_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + max(30.0, min(600.0, ctx.time_left() - 60))
    while time.monotonic() < deadline:
        try:
            chime.get_media_pipeline(MediaPipelineId=pipeline_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise TimeoutError(f"deleted media insights pipeline {pipeline_id} was still readable when the wait ended")


def _pipelines_using(chime, config_arn: str) -> list:
    """Ids of media insights pipelines built from ``config_arn``."""
    found, token = [], None
    while True:
        page = chime.list_media_pipelines(**({"NextToken": token} if token else {}))
        for summary in page["MediaPipelines"]:
            try:
                got = chime.get_media_pipeline(MediaPipelineId=summary["MediaPipelineId"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NotFoundException":
                    continue
                raise
            insights = got["MediaPipeline"].get("MediaInsightsPipeline") or {}
            if insights.get("MediaInsightsPipelineConfigurationArn") == config_arn:
                found.append(summary["MediaPipelineId"])
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A media insights pipeline whose configuration has a voice analytics processor but neither a
    Transcribe processor nor a recording sink is refused, and no pipeline is started from it; the
    same configuration plus a Transcribe processor starts a pipeline on the same audio stream.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/dg/call-analytics-processor-and-output-destinations.html
    """
    chime = ctx.client("chime-sdk-media-pipelines")
    sink_arn = _sink_stream(ctx)
    audio_arn = _audio_stream(ctx)
    role_arn = _access_role(ctx, sink_arn)

    voice = {
        "Type": "VoiceAnalyticsProcessor",
        "VoiceAnalyticsProcessorConfiguration": {
            "SpeakerSearchStatus": "Enabled",
            "VoiceToneAnalysisStatus": "Enabled",
        },
    }
    sink = {"Type": "KinesisDataStreamSink", "KinesisDataStreamSinkConfiguration": {"InsightsTarget": sink_arn}}
    transcribe = {
        "Type": "AmazonTranscribeProcessor",
        "AmazonTranscribeProcessorConfiguration": {"LanguageCode": "en-US"},
    }
    voice_only = _configuration(ctx, chime, role_arn, [voice, sink])
    with_transcribe = _configuration(ctx, chime, role_arn, [transcribe, voice, sink])

    source = {
        "Streams": [
            {
                "StreamArn": audio_arn,
                "StreamChannelDefinition": {
                    "NumberOfChannels": 1,
                    "ChannelDefinitions": [{"ChannelId": 0, "ParticipantRole": "CUSTOMER"}],
                },
            }
        ],
        "MediaEncoding": "pcm",
        "MediaSampleRate": 8000,
    }

    def start(config_arn: str):
        return chime.create_media_insights_pipeline(
            MediaInsightsPipelineConfigurationArn=config_arn,
            KinesisVideoStreamSourceRuntimeConfiguration=source,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    control = start(with_transcribe)["MediaInsightsPipeline"]
    control_id = control["MediaPipelineId"]
    ctx.on_cleanup(lambda pid=control_id: _delete_pipeline(ctx, chime, pid))
    assert _UUID.fullmatch(control_id), f"the control pipeline id is not a UUID: {control_id!r}"
    assert control["MediaInsightsPipelineConfigurationArn"] == with_transcribe, (
        "the control pipeline names a configuration other than the one it was started from: "
        f"{control['MediaInsightsPipelineConfigurationArn']!r}"
    )

    started: list = []
    try:
        refused = _refusal(lambda: start(voice_only))
    finally:
        # Read before deleting, so a pipeline a wrongly accepting target started is still seen.
        started = _pipelines_using(chime, voice_only)
        for stray in started:
            _delete_pipeline(ctx, chime, stray)
    assert refused == ("BadRequestException", _REFUSAL), (
        f"a voice-analytics-only configuration was answered with {refused!r}, expected "
        f"BadRequestException {_REFUSAL!r}"
    )
    assert started == [], f"the refused request still left {len(started)} pipeline(s) behind"
    controls = _pipelines_using(chime, with_transcribe)
    assert controls == [control_id], (
        f"the control configuration should back exactly its one pipeline, found {len(controls)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
