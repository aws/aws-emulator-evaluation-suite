"""insights-configuration-deleted-stream-sink-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-configuration-deleted-stream-sink-rejected"
GROUP = "sinks"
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


def _open_stream(ctx, kinesis, prefix: str) -> tuple:
    """Create a one-shard stream and wait until it is ACTIVE; returns (name, ARN)."""
    name = ctx.unique_name(prefix)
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
    return name, kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]


def _writer_role(ctx, stream_arns: list) -> str:
    """A role media pipelines assume to put transcripts on the given streams."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-sinkrole-")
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
                "Resource": stream_arns,
            },
            {"Effect": "Allow", "Action": "transcribe:StartStreamTranscription", "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="transcript-writer", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="transcript-writer"),
            "NoSuchEntity",
        )
    )
    return arn


def _elements(stream_arn: str) -> list:
    return [
        {
            "Type": "AmazonTranscribeProcessor",
            "AmazonTranscribeProcessorConfiguration": {"LanguageCode": "en-US"},
        },
        {
            "Type": "KinesisDataStreamSink",
            "KinesisDataStreamSinkConfiguration": {"InsightsTarget": stream_arn},
        },
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A media insights configuration resolves its Kinesis sink: a live stream is accepted, and
    the same request naming a stream that was deleted is refused as not found and never stored.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_media-pipelines-chime_KinesisDataStreamSinkConfiguration.html
    """
    kinesis = ctx.client("kinesis")
    chime = ctx.client("chime-sdk-media-pipelines")
    _, live_arn = _open_stream(ctx, kinesis, "sim2real-xsvc-live-")
    dropped_name, dropped_arn = _open_stream(ctx, kinesis, "sim2real-xsvc-dropped-")
    role_arn = _writer_role(ctx, [live_arn, dropped_arn])

    accepted = ctx.unique_name("sim2real-xsvc-cfg-live-")
    for attempt in range(8):
        try:
            made = chime.create_media_insights_pipeline_configuration(
                MediaInsightsPipelineConfigurationName=accepted,
                ResourceAccessRoleArn=role_arn,
                Elements=_elements(live_arn),
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # The service cannot assume a role created moments ago.
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 7:
                raise
            time.sleep(min(2 * 2**attempt, 16))
    accepted_arn = made["MediaInsightsPipelineConfiguration"]["MediaInsightsPipelineConfigurationArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: chime.delete_media_insights_pipeline_configuration(Identifier=accepted_arn),
            "NotFoundException",
        )
    )

    kinesis.delete_stream(StreamName=dropped_name)
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=dropped_name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    refused_name = ctx.unique_name("sim2real-xsvc-cfg-dropped-")
    got = _refused(
        lambda: chime.create_media_insights_pipeline_configuration(
            MediaInsightsPipelineConfigurationName=refused_name,
            ResourceAccessRoleArn=role_arn,
            Elements=_elements(dropped_arn),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )
    assert got == ("NotFoundException", "Unable to find the requested identifier"), (
        f"a sink naming the deleted stream answered {got!r}"
    )
    stored = _refused(lambda: chime.get_media_insights_pipeline_configuration(Identifier=refused_name))
    assert stored == ("NotFoundException", "Unable to find the requested identifier"), (
        f"reading the refused configuration answered {stored!r}"
    )

    read = chime.get_media_insights_pipeline_configuration(Identifier=accepted_arn)[
        "MediaInsightsPipelineConfiguration"
    ]
    targets = [
        e["KinesisDataStreamSinkConfiguration"]["InsightsTarget"]
        for e in read["Elements"]
        if e["Type"] == "KinesisDataStreamSink"
    ]
    assert targets == [live_arn], f"the accepted configuration names {len(targets)} stream sink(s), not the live one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
