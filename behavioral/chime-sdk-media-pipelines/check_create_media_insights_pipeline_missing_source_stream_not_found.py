"""create-media-insights-pipeline-missing-source-stream-not-found."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-media-insights-pipeline-missing-source-stream-not-found"
GROUP = "errors"
SERVICES = ["chime-sdk-media-pipelines"]

_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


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
    name = ctx.unique_name("sim2real-mipn-sink-")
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
    name = ctx.unique_name("sim2real-mipn-audio-")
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
    name = ctx.unique_name("sim2real-mipn-role-")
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
    name = ctx.unique_name("sim2real-mipn-cfg-")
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
    if got != ("NotFoundException", "Unable to find the requested identifier"):
        raise AssertionError(f"reading a deleted pipeline answered {got!r}")


def _started_from(chime, config_arn: str) -> list:
    """Ids of pipelines, read across every ListMediaPipelines page, built from ``config_arn``."""
    ids, token = [], None
    while True:
        page = chime.list_media_pipelines(**({"NextToken": token} if token else {}))
        for summary in page["MediaPipelines"]:
            try:
                read = chime.get_media_pipeline(MediaPipelineId=summary["MediaPipelineId"])["MediaPipeline"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NotFoundException":
                    continue
                raise
            if (read.get("MediaInsightsPipeline") or {}).get("MediaInsightsPipelineConfigurationArn") == config_arn:
                ids.append(summary["MediaPipelineId"])
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """Starting a media insights pipeline on a video stream ARN that names no stream in the account
    is refused as not found and starts nothing; the same request on an existing stream starts one.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_media-pipelines-chime_CreateMediaInsightsPipeline.html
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

    def start(stream_arn: str):
        return chime.create_media_insights_pipeline(
            MediaInsightsPipelineConfigurationArn=config_arn,
            KinesisVideoStreamSourceRuntimeConfiguration={
                "Streams": [
                    {
                        "StreamArn": stream_arn,
                        "StreamChannelDefinition": {
                            "NumberOfChannels": 1,
                            "ChannelDefinitions": [{"ChannelId": 0, "ParticipantRole": "CUSTOMER"}],
                        },
                    }
                ],
                "MediaEncoding": "pcm",
                "MediaSampleRate": 8000,
            },
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["MediaInsightsPipeline"]["MediaPipelineId"]

    # Same account, Region and ARN form as the real stream, but a name never created.
    absent = ctx.unique_name("sim2real-mipn-absent-")
    absent_arn = f"arn:aws:kinesisvideo:{ctx.region}:{ctx.account}:stream/{absent}/1700000000000"
    strays: list = []
    try:
        refused = _refusal(lambda: start(absent_arn))
    finally:
        # Read before deleting, so a pipeline the refused request started is still seen.
        strays = _started_from(chime, config_arn)
        for stray in strays:
            _delete_if_present(ctx, chime, stray)
    expected = ("NotFoundException", "Unable to find the requested identifier")
    assert refused == expected, f"a missing source stream was answered with {refused!r}, expected {expected!r}"
    assert strays == [], f"the refused request left {len(strays)} pipeline(s) behind"

    control = start(audio_arn)
    ctx.on_cleanup(lambda pid=control: _delete_if_present(ctx, chime, pid))
    assert _UUID.fullmatch(control), f"the started pipeline id is not a UUID: {control!r}"
    assert _started_from(chime, config_arn) == [control], (
        "the same request on an existing stream did not start exactly one pipeline"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
