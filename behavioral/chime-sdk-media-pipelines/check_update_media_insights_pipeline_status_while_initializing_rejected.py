"""update-media-insights-pipeline-status-while-initializing-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-media-insights-pipeline-status-while-initializing-rejected"
GROUP = "state"
SERVICES = ["chime-sdk-media-pipelines"]

_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_MISSING = "Unable to find the requested identifier"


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
    name = ctx.unique_name("sim2real-mips-sink-")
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
    name = ctx.unique_name("sim2real-mips-audio-")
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
    name = ctx.unique_name("sim2real-mips-role-")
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
    name = ctx.unique_name("sim2real-mips-cfg-")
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


def _gone(ctx, chime, pipeline_id: str) -> tuple:
    """Poll GetMediaPipeline, within the check's remaining budget, until it refuses; return that
    refusal's (code, message). The wait is not graded; a pipeline still readable raises."""
    deadline = time.monotonic() + max(30.0, min(600.0, ctx.time_left() - 60))
    while time.monotonic() < deadline:
        try:
            chime.get_media_pipeline(MediaPipelineId=pipeline_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        time.sleep(2)
    raise TimeoutError(f"deleted media insights pipeline {pipeline_id} was still readable when the wait ended")


def _delete_if_present(ctx, chime, pipeline_id: str) -> None:
    """Cleanup for a pipeline the body may already have deleted; waits until it is unreadable."""
    try:
        chime.delete_media_pipeline(MediaPipelineId=pipeline_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    got = _gone(ctx, chime, pipeline_id)
    if got != ("NotFoundException", _MISSING):
        raise AssertionError(f"reading a deleted pipeline answered {got!r}")


def _status(chime, pipeline_id: str) -> str:
    return chime.get_media_pipeline(MediaPipelineId=pipeline_id)["MediaPipeline"]["MediaInsightsPipeline"]["Status"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """Pause and Resume on a media insights pipeline whose stream has carried no media are refused
    as a conflict naming its Initializing status, and the refused Pause leaves it unpaused; once the
    pipeline is deleted, the same Pause on its id is refused as not found instead.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_media-pipelines-chime_UpdateMediaInsightsPipelineStatus.html
    """
    chime = ctx.client("chime-sdk-media-pipelines")
    sink_arn = _sink_stream(ctx)
    audio_arn = _audio_stream(ctx)
    role_arn = _access_role(ctx, sink_arn)
    config_arn = _configuration(
        ctx,
        chime,
        role_arn,
        [
            {"Type": "AmazonTranscribeProcessor", "AmazonTranscribeProcessorConfiguration": {"LanguageCode": "en-US"}},
            {"Type": "KinesisDataStreamSink", "KinesisDataStreamSinkConfiguration": {"InsightsTarget": sink_arn}},
        ],
    )
    pipeline_id = chime.create_media_insights_pipeline(
        MediaInsightsPipelineConfigurationArn=config_arn,
        KinesisVideoStreamSourceRuntimeConfiguration={
            "Streams": [
                {
                    "StreamArn": audio_arn,
                    "StreamChannelDefinition": {
                        "NumberOfChannels": 1,
                        "ChannelDefinitions": [{"ChannelId": 0, "ParticipantRole": "AGENT"}],
                    },
                }
            ],
            "MediaEncoding": "pcm",
            "MediaSampleRate": 8000,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["MediaInsightsPipeline"]["MediaPipelineId"]
    ctx.on_cleanup(lambda pid=pipeline_id: _delete_if_present(ctx, chime, pid))
    assert _UUID.fullmatch(pipeline_id), f"the started pipeline id is not a UUID: {pipeline_id!r}"

    def update(status: str) -> tuple:
        return _refusal(lambda: chime.update_media_insights_pipeline_status(Identifier=pipeline_id, UpdateStatus=status))

    expected = ("ConflictException", "Resource with status Initializing cannot be updated")
    for status in ("Pause", "Resume"):
        got = update(status)
        assert got == expected, f"{status} on a pipeline with no media answered {got!r}, expected {expected!r}"
    after = _status(chime, pipeline_id)
    assert after != "Paused", "a refused Pause still paused the pipeline"

    # The same request on the same id, once the pipeline is gone, is refused for a different reason.
    _delete_if_present(ctx, chime, pipeline_id)
    deleted = update("Pause")
    assert deleted == ("NotFoundException", _MISSING), f"Pause on the deleted pipeline answered {deleted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
