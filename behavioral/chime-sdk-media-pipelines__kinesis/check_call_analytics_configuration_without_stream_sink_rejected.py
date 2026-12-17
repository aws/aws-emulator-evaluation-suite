"""call-analytics-configuration-without-stream-sink-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "call-analytics-configuration-without-stream-sink-rejected"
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


def _data_stream(ctx) -> str:
    """A one-shard Kinesis data stream to receive insights; returns its ARN."""
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-xsvc-insights-")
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
    summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    return summary["StreamARN"]


def _queue(ctx) -> str:
    """A standard SQS queue offered as a second insights destination; returns its ARN."""
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-extra-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]


def _pipeline_role(ctx, stream_arn: str, queue_arn: str) -> str:
    """A role the media pipelines service assumes to write to both destinations."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-cara-")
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
                "Resource": stream_arn,
            },
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
            {
                "Effect": "Allow",
                "Action": "transcribe:StartCallAnalyticsStreamTranscription",
                "Resource": "*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="insights-delivery", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="insights-delivery"),
            "NoSuchEntity",
        )
    )
    return arn


def _create_configuration(ctx, chime, name: str, role_arn: str, elements: list) -> str:
    """Create a configuration, waiting out IAM propagation of the new role; returns its ARN."""
    for attempt in range(8):
        try:
            made = chime.create_media_insights_pipeline_configuration(
                MediaInsightsPipelineConfigurationName=name,
                ResourceAccessRoleArn=role_arn,
                Elements=elements,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by the service.
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 7:
                raise
            time.sleep(min(2 * 2**attempt, 16))
    arn = made["MediaInsightsPipelineConfiguration"]["MediaInsightsPipelineConfigurationArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: chime.delete_media_insights_pipeline_configuration(Identifier=arn),
            "NotFoundException",
        )
    )
    return arn


def _configuration_names(chime) -> set:
    """Every configuration name ListMediaInsightsPipelineConfigurations returns, all pages."""
    names, token = set(), None
    while True:
        page = chime.list_media_insights_pipeline_configurations(**({"NextToken": token} if token else {}))
        names.update(c["MediaInsightsPipelineConfigurationName"] for c in page["MediaInsightsPipelineConfigurations"])
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Call Analytics configuration whose only sink is an SQS queue is refused for a missing
    required sink, and adding the Kinesis data stream sink is what makes it acceptable.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/dg/call-analytics-processor-and-output-destinations.html
    """
    chime = ctx.client("chime-sdk-media-pipelines")
    stream_arn = _data_stream(ctx)
    queue_arn = _queue(ctx)
    role_arn = _pipeline_role(ctx, stream_arn, queue_arn)
    analytics = {
        "Type": "AmazonTranscribeCallAnalyticsProcessor",
        "AmazonTranscribeCallAnalyticsProcessorConfiguration": {"LanguageCode": "en-GB"},
    }
    queue_sink = {"Type": "SqsQueueSink", "SqsQueueSinkConfiguration": {"InsightsTarget": queue_arn}}
    stream_sink = {
        "Type": "KinesisDataStreamSink",
        "KinesisDataStreamSinkConfiguration": {"InsightsTarget": stream_arn},
    }

    # A first accepted configuration also waits out the new role's propagation.
    warm = ctx.unique_name("sim2real-xsvc-ca-warm-")
    _create_configuration(ctx, chime, warm, role_arn, [analytics, stream_sink])

    name = ctx.unique_name("sim2real-xsvc-ca-queue-")
    got = _refused(
        lambda: chime.create_media_insights_pipeline_configuration(
            MediaInsightsPipelineConfigurationName=name,
            ResourceAccessRoleArn=role_arn,
            Elements=[analytics, queue_sink],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )
    assert got == ("BadRequestException", "One or more required sinks are missing"), (
        f"Call Analytics with only a queue sink answered {got!r}"
    )
    gone = _refused(lambda: chime.get_media_insights_pipeline_configuration(Identifier=name))
    assert gone == ("NotFoundException", "Unable to find the requested identifier"), (
        f"reading the refused configuration by name answered {gone!r}"
    )

    arn = _create_configuration(ctx, chime, name, role_arn, [analytics, stream_sink])
    read = chime.get_media_insights_pipeline_configuration(Identifier=name)[
        "MediaInsightsPipelineConfiguration"
    ]
    assert read["MediaInsightsPipelineConfigurationArn"] == arn, (
        f"the configuration read by name has ARN shape {read['MediaInsightsPipelineConfigurationArn'][:30]!r}"
    )
    kinds = sorted(e["Type"] for e in read["Elements"])
    assert kinds == ["AmazonTranscribeCallAnalyticsProcessor", "KinesisDataStreamSink"], (
        f"the accepted configuration reads back with elements {kinds!r}"
    )
    target = [e for e in read["Elements"] if e["Type"] == "KinesisDataStreamSink"][0]
    assert target["KinesisDataStreamSinkConfiguration"]["InsightsTarget"] == stream_arn, (
        "the stream sink reads back naming a different stream"
    )
    assert _listed_eventually(chime, name), (
        "the accepted configuration is never listed"
    )


def _listed_eventually(chime, name: str) -> bool:
    """Whether ``name`` appears in the configuration list within a minute."""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if name in _configuration_names(chime):
            return True
        time.sleep(2)
    return False


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
