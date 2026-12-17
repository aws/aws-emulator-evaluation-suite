"""insights-configuration-unlisted-pii-entity-type-stored-verbatim."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-configuration-unlisted-pii-entity-type-stored-verbatim"
GROUP = "validation"
SERVICES = ["chime-sdk-media-pipelines"]

_PIPELINE_PRINCIPAL = "mediapipelines.chime.amazonaws.com"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _insights_stream(ctx) -> str:
    """A one-shard stream the configuration's transcript sink points at; returns its ARN."""
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-pii-free-")
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    deadline = time.monotonic() + 120
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            stream_arn = summary["StreamARN"]
            assert re.fullmatch(
                rf"arn:[^:]+:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(name)}",
                stream_arn,
            ), f"stream ARN {stream_arn!r} does not name stream {name!r} in this account and region"
            return stream_arn
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stayed {summary['StreamStatus']!r} for 120 s")
        time.sleep(2)


def _access_role(ctx, stream_arn: str) -> str:
    """A role the media pipelines service assumes to write insights into the stream."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-pii-free-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": _PIPELINE_PRINCIPAL},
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
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role ARN {arn!r} does not name role {name!r} in this account"
    )
    writes = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["kinesis:PutRecord", "kinesis:PutRecords", "kinesis:DescribeStream"],
                "Resource": stream_arn,
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="stream-writes", PolicyDocument=json.dumps(writes))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="stream-writes"),
            "NoSuchEntity",
        )
    )
    return arn


def _create(ctx, chime, **kwargs) -> dict:
    """Create a configuration, waiting out only the refusal a role not yet visible to the service gives."""
    for attempt in range(10):
        try:
            return chime.create_media_insights_pipeline_configuration(**kwargs)[
                "MediaInsightsPipelineConfiguration"
            ]
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "ForbiddenException" and (
                "role" in err.get("Message", "").lower()
            )
            if not propagating or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _listed_names(chime) -> set[str]:
    names: set[str] = set()
    token = None
    while True:
        page = chime.list_media_insights_pipeline_configurations(
            **({"NextToken": token} if token else {})
        )
        names.update(
            c["MediaInsightsPipelineConfigurationName"]
            for c in page["MediaInsightsPipelineConfigurations"]
        )
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Call Analytics processor accepts a PiiEntityTypes list naming a type outside the documented
    set: the value is stored as sent, beside a listed type, and the configuration is listed.
    """
    chime = ctx.client("chime-sdk-media-pipelines")
    stream_arn = _insights_stream(ctx)
    role_arn = _access_role(ctx, stream_arn)
    name = ctx.unique_name("sim2real-pii-free-")
    entity_types = "NAME,SALARY"
    created = _create(
        ctx,
        chime,
        MediaInsightsPipelineConfigurationName=name,
        ResourceAccessRoleArn=role_arn,
        Elements=[
            {
                "Type": "AmazonTranscribeCallAnalyticsProcessor",
                "AmazonTranscribeCallAnalyticsProcessorConfiguration": {
                    "LanguageCode": "en-US",
                    "ContentIdentificationType": "PII",
                    "PiiEntityTypes": entity_types,
                },
            },
            {
                "Type": "KinesisDataStreamSink",
                "KinesisDataStreamSinkConfiguration": {"InsightsTarget": stream_arn},
            },
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    config_arn = created["MediaInsightsPipelineConfigurationArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: chime.delete_media_insights_pipeline_configuration(Identifier=config_arn),
            "NotFoundException",
        )
    )
    assert re.fullmatch(
        rf"arn:[^:]+:chime:{re.escape(ctx.region)}:{ctx.account}:"
        rf"media-insights-pipeline-configuration/{re.escape(name)}",
        config_arn,
    ), f"configuration ARN {config_arn!r} does not name configuration {name!r} here"

    stored = chime.get_media_insights_pipeline_configuration(Identifier=config_arn)[
        "MediaInsightsPipelineConfiguration"
    ]
    assert stored["MediaInsightsPipelineConfigurationName"] == name, (
        f"read back name {stored['MediaInsightsPipelineConfigurationName']!r}, expected {name!r}"
    )
    processors = [
        e for e in stored["Elements"] if e["Type"] == "AmazonTranscribeCallAnalyticsProcessor"
    ]
    assert len(processors) == 1, f"expected one Call Analytics processor, read back {stored['Elements']!r}"
    settings = processors[0]["AmazonTranscribeCallAnalyticsProcessorConfiguration"]
    assert settings.get("PiiEntityTypes") == entity_types, (
        f"PiiEntityTypes read back {settings.get('PiiEntityTypes')!r}, expected {entity_types!r}"
    )
    assert settings.get("ContentIdentificationType") == "PII", (
        f"ContentIdentificationType read back {settings.get('ContentIdentificationType')!r}"
    )
    assert "ContentRedactionType" not in settings, (
        f"ContentRedactionType appeared though it was never sent: {settings!r}"
    )
    listed = _listed_names(chime)
    assert name in listed, f"configuration {name!r} is missing from the listing"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
