"""update-insights-configuration-duplicate-transcribe-processors-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-insights-configuration-duplicate-transcribe-processors-rejected"
GROUP = "negative-classes"
SERVICES = ["chime-sdk-media-pipelines"]

_DUPLICATE = "Duplicate Transcribe processors are not allowed"


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()``; only the given not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple:
    """(code, message) of a refused call; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _element_types(chime, arn: str) -> list:
    found = chime.get_media_insights_pipeline_configuration(Identifier=arn)
    return [e["Type"] for e in found["MediaInsightsPipelineConfiguration"]["Elements"]]


def _settled(read, want, budget_s: float = 30.0):
    """Read until it returns ``want`` or the budget ends; returns the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want or time.monotonic() >= deadline:
            return got
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Updating an insights configuration to hold both a Transcribe and a Transcribe Call Analytics
    processor is refused and the stored elements stay as they were; an update that adds a voice
    analytics processor instead is accepted and replaces them.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/dg/call-analytics-processor-and-output-destinations.html
    """
    chime = ctx.client("chime-sdk-media-pipelines")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-upd-dup-out-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
                             "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]

    role = ctx.unique_name("sim2real-upd-dup-role-")
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "mediapipelines.chime.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["kinesis:PutRecord", "kinesis:PutRecords", "kinesis:DescribeStream"],
         "Resource": stream_arn},
        {"Effect": "Allow", "Action": ["transcribe:StartStreamTranscription", "kinesisvideo:GetMedia",
                                       "kinesisvideo:GetDataEndpoint", "kinesisvideo:DescribeStream"],
         "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="insights-output", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="insights-output"),
                             "NoSuchEntity"))

    transcribe = {"Type": "AmazonTranscribeProcessor",
                  "AmazonTranscribeProcessorConfiguration": {"LanguageCode": "en-US"}}
    call_analytics = {"Type": "AmazonTranscribeCallAnalyticsProcessor",
                      "AmazonTranscribeCallAnalyticsProcessorConfiguration": {"LanguageCode": "en-US"}}
    voice = {"Type": "VoiceAnalyticsProcessor",
             "VoiceAnalyticsProcessorConfiguration": {"SpeakerSearchStatus": "Disabled",
                                                      "VoiceToneAnalysisStatus": "Enabled"}}
    output = {"Type": "KinesisDataStreamSink", "KinesisDataStreamSinkConfiguration": {"InsightsTarget": stream_arn}}

    name = ctx.unique_name("sim2real-upd-dup-cfg-")
    for attempt in range(8):
        try:
            created = chime.create_media_insights_pipeline_configuration(
                MediaInsightsPipelineConfigurationName=name, ResourceAccessRoleArn=role_arn,
                Elements=[transcribe, output], Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["MediaInsightsPipelineConfiguration"]
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by the service.
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 7:
                raise
            time.sleep(min(2 * 2 ** attempt, 16))
    config_arn = created["MediaInsightsPipelineConfigurationArn"]
    ctx.on_cleanup(_teardown(lambda: chime.delete_media_insights_pipeline_configuration(Identifier=config_arn),
                             "NotFoundException"))
    assert config_arn.endswith(f":media-insights-pipeline-configuration/{name}"), (
        f"configuration ARN does not end with its name: {config_arn!r}")
    before = _element_types(chime, config_arn)
    assert before == ["AmazonTranscribeProcessor", "KinesisDataStreamSink"], f"stored elements: {before!r}"

    got = _refused(lambda: chime.update_media_insights_pipeline_configuration(
        Identifier=config_arn, ResourceAccessRoleArn=role_arn, Elements=[transcribe, call_analytics, output]))
    assert got == ("BadRequestException", _DUPLICATE), f"an update with two Transcribe processors answered {got!r}"
    kept = _element_types(chime, config_arn)
    assert kept == before, f"a refused update changed the stored elements to {kept!r}"

    chime.update_media_insights_pipeline_configuration(
        Identifier=config_arn, ResourceAccessRoleArn=role_arn, Elements=[transcribe, voice, output])
    want = ["AmazonTranscribeProcessor", "VoiceAnalyticsProcessor", "KinesisDataStreamSink"]
    after = _settled(lambda: _element_types(chime, config_arn), want)
    assert after == want, f"the accepted update left elements {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
