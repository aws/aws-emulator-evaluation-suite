"""call-analytics-pipeline-non-pcm-encoding-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "call-analytics-pipeline-non-pcm-encoding-rejected"
GROUP = "source-audio"
SERVICES = ["chime-sdk-media-pipelines", "kinesis"]


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; a failure other than the resource's own not-found codes raises."""

    def undo_once() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return undo_once


def _refused(call) -> tuple:
    """(code, message) of the error ``call`` raises; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _insights_stream(ctx) -> str:
    """A one-shard Kinesis data stream for the analytics output; returns its ARN."""
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-xsvc-tca-out-")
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


def _call_audio(ctx) -> str:
    """A Kinesis video stream that carries the call audio; returns its ARN."""
    video = ctx.client("kinesisvideo")
    arn = video.create_stream(
        StreamName=ctx.unique_name("sim2real-xsvc-tca-in-"),
        DataRetentionInHours=1,
        Tags={"sim2real": CHECK},
    )["StreamARN"]
    ctx.on_cleanup(
        _teardown(lambda: video.delete_stream(StreamARN=arn), "ResourceNotFoundException")
    )
    return arn


def _analytics_role(ctx, out_arn: str, audio_arn: str) -> str:
    """A role media pipelines assume to read the call audio and write analytics."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-tcarole-")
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
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["kinesis:PutRecord", "kinesis:PutRecords", "kinesis:DescribeStream"],
                "Resource": out_arn,
            },
            {
                "Effect": "Allow",
                "Action": ["kinesisvideo:GetDataEndpoint", "kinesisvideo:GetMedia", "kinesisvideo:DescribeStream"],
                "Resource": audio_arn,
            },
            {
                "Effect": "Allow",
                "Action": "transcribe:StartCallAnalyticsStreamTranscription",
                "Resource": "*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="call-analytics", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="call-analytics"), "NoSuchEntity")
    )
    return arn


def _wait_unreadable(ctx, chime, pipeline_id: str) -> None:
    """Delete a pipeline and poll until reads refuse it, so its role and streams outlive it."""
    try:
        chime.delete_media_pipeline(MediaPipelineId=pipeline_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + max(30.0, min(300.0, (ctx.time_left() or 900.0) - 30))
    while time.monotonic() < deadline:
        try:
            chime.get_media_pipeline(MediaPipelineId=pipeline_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"pipeline {pipeline_id} was still readable after its delete")


def _pipelines_using(chime, config_arn: str) -> list:
    """Ids of every listed media insights pipeline started from ``config_arn``."""
    ids, token = [], None
    while True:
        page = chime.list_media_pipelines(**({"NextToken": token} if token else {}))
        for summary in page["MediaPipelines"]:
            detail = chime.get_media_pipeline(MediaPipelineId=summary["MediaPipelineId"])["MediaPipeline"]
            insights = detail.get("MediaInsightsPipeline") or {}
            if insights.get("MediaInsightsPipelineConfigurationArn") == config_arn:
                ids.append(summary["MediaPipelineId"])
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Call Analytics pipeline takes only pcm source audio: opus and the upper-case PCM spelling
    are refused by the encoding enum and start nothing, while pcm starts a pipeline that reads back.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/dg/call-analytics-processor-and-output-destinations.html
    """
    chime = ctx.client("chime-sdk-media-pipelines")
    out_arn = _insights_stream(ctx)
    audio_arn = _call_audio(ctx)
    role_arn = _analytics_role(ctx, out_arn, audio_arn)
    elements = [
        {
            "Type": "AmazonTranscribeCallAnalyticsProcessor",
            "AmazonTranscribeCallAnalyticsProcessorConfiguration": {"LanguageCode": "en-US"},
        },
        {
            "Type": "KinesisDataStreamSink",
            "KinesisDataStreamSinkConfiguration": {"InsightsTarget": out_arn},
        },
    ]
    config_name = ctx.unique_name("sim2real-xsvc-tca-cfg-")
    for attempt in range(8):
        try:
            made = chime.create_media_insights_pipeline_configuration(
                MediaInsightsPipelineConfigurationName=config_name,
                ResourceAccessRoleArn=role_arn,
                Elements=elements,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # The service cannot assume a role created moments ago.
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 7:
                raise
            time.sleep(min(2 * 2**attempt, 16))
    config_arn = made["MediaInsightsPipelineConfiguration"]["MediaInsightsPipelineConfigurationArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: chime.delete_media_insights_pipeline_configuration(Identifier=config_arn),
            "NotFoundException",
        )
    )

    layout = {
        "NumberOfChannels": 2,
        "ChannelDefinitions": [
            {"ChannelId": 0, "ParticipantRole": "AGENT"},
            {"ChannelId": 1, "ParticipantRole": "CUSTOMER"},
        ],
    }

    def start(encoding: str):
        return chime.create_media_insights_pipeline(
            MediaInsightsPipelineConfigurationArn=config_arn,
            KinesisVideoStreamSourceRuntimeConfiguration={
                "Streams": [{"StreamArn": audio_arn, "StreamChannelDefinition": layout}],
                "MediaEncoding": encoding,
                "MediaSampleRate": 8000,
            },
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    for encoding in ("opus", "PCM"):
        got = _refused(lambda enc=encoding: start(enc))
        expected = (
            "ValidationException",
            f"1 validation error detected: Value '{encoding}' at "
            "'kinesisVideoStreamSourceRuntimeConfiguration.mediaEncoding' failed to satisfy "
            "constraint: Member must satisfy enum value set: [pcm]",
        )
        assert got == expected, f"media encoding {encoding!r} answered {got!r}"

    pipeline_id = start("pcm")["MediaInsightsPipeline"]["MediaPipelineId"]
    ctx.on_cleanup(lambda pid=pipeline_id: _wait_unreadable(ctx, chime, pid))
    runtime = chime.get_media_pipeline(MediaPipelineId=pipeline_id)["MediaPipeline"][
        "MediaInsightsPipeline"
    ]["KinesisVideoStreamSourceRuntimeConfiguration"]
    assert (runtime["MediaEncoding"], runtime["MediaSampleRate"]) == ("pcm", 8000), (
        f"the started pipeline reads back encoding {runtime['MediaEncoding']!r} at {runtime['MediaSampleRate']!r} Hz"
    )
    started = _pipelines_using(chime, config_arn)
    assert started == [pipeline_id], f"{len(started)} pipeline(s) run from this configuration, expected only the pcm one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
