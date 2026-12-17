"""tag-insights-configuration-reserved-aws-prefix-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-insights-configuration-reserved-aws-prefix-key-rejected"
GROUP = "negative-classes"
SERVICES = ["chime-sdk-media-pipelines"]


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


def _tag_map(chime, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in chime.list_tags_for_resource(ResourceARN=arn)["Tags"]}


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
    """Tagging an insights configuration with a key in the reserved aws: namespace is refused and adds
    no tag, even beside a legal tag in the same request; the legal tag alone is then accepted and listed.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_media-pipelines-chime_TagResource.html
    """
    chime = ctx.client("chime-sdk-media-pipelines")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-tagres-out-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
                             "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]

    role = ctx.unique_name("sim2real-tagres-role-")
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "mediapipelines.chime.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["kinesis:PutRecord", "kinesis:PutRecords", "kinesis:DescribeStream"],
         "Resource": stream_arn},
        {"Effect": "Allow", "Action": ["transcribe:StartStreamTranscription"], "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="tagres-output", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="tagres-output"),
                             "NoSuchEntity"))

    name = ctx.unique_name("sim2real-tagres-cfg-")
    elements = [
        {"Type": "AmazonTranscribeProcessor", "AmazonTranscribeProcessorConfiguration": {"LanguageCode": "en-US"}},
        {"Type": "KinesisDataStreamSink", "KinesisDataStreamSinkConfiguration": {"InsightsTarget": stream_arn}},
    ]
    for attempt in range(8):
        try:
            config_arn = chime.create_media_insights_pipeline_configuration(
                MediaInsightsPipelineConfigurationName=name, ResourceAccessRoleArn=role_arn,
                Elements=elements, Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["MediaInsightsPipelineConfiguration"]["MediaInsightsPipelineConfigurationArn"]
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by the service.
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 7:
                raise
            time.sleep(min(2 * 2 ** attempt, 16))
    ctx.on_cleanup(_teardown(lambda: chime.delete_media_insights_pipeline_configuration(Identifier=config_arn),
                             "NotFoundException"))
    assert config_arn.endswith(f":media-insights-pipeline-configuration/{name}"), (
        f"configuration ARN does not end with its name: {config_arn!r}")
    assert _tag_map(chime, config_arn) == {"sim2real": CHECK}, "the created tag is not listed alone"

    reserved = "aws:costcenter"
    got = _refused(lambda: chime.tag_resource(
        ResourceARN=config_arn, Tags=[{"Key": "team", "Value": "insights"}, {"Key": reserved, "Value": "x"}]))
    assert got == ("BadRequestException", "Caller is an end user and not allowed to mutate system tags"), f"a reserved tag key answered {got!r}"
    unchanged = _tag_map(chime, config_arn)
    assert unchanged == {"sim2real": CHECK}, f"a refused tag request still changed the tags to {unchanged!r}"

    chime.tag_resource(ResourceARN=config_arn, Tags=[{"Key": "team", "Value": "insights"}])
    want = {"sim2real": CHECK, "team": "insights"}
    final = _settled(lambda: _tag_map(chime, config_arn), want)
    assert final == want, f"the accepted tag left tags {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
