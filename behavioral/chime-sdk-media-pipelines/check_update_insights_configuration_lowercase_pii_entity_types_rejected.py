"""update-insights-configuration-lowercase-pii-entity-types-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-insights-configuration-lowercase-pii-entity-types-rejected"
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _insights_stream(ctx) -> str:
    """A one-shard stream the configuration's transcript sink points at; returns its ARN."""
    kinesis = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-pii-upd-")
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
    name = ctx.unique_name("sim2real-pii-upd-")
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


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Updating a Call Analytics processor with lower-case PiiEntityTypes is refused and leaves the
    stored list as it was, while the same update in upper case replaces it.
    """
    chime = ctx.client("chime-sdk-media-pipelines")
    stream_arn = _insights_stream(ctx)
    role_arn = _access_role(ctx, stream_arn)
    name = ctx.unique_name("sim2real-pii-upd-")

    def elements(entity_types: str) -> list:
        return [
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
        ]

    def stored_types() -> str | None:
        stored = chime.get_media_insights_pipeline_configuration(Identifier=config_arn)[
            "MediaInsightsPipelineConfiguration"
        ]
        processors = [
            e for e in stored["Elements"] if e["Type"] == "AmazonTranscribeCallAnalyticsProcessor"
        ]
        assert len(processors) == 1, f"expected one Call Analytics processor, read {stored['Elements']!r}"
        return processors[0]["AmazonTranscribeCallAnalyticsProcessorConfiguration"].get(
            "PiiEntityTypes"
        )

    original = "SSN,PIN"
    created = _create(
        ctx,
        chime,
        MediaInsightsPipelineConfigurationName=name,
        ResourceAccessRoleArn=role_arn,
        Elements=elements(original),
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
    before = stored_types()
    assert before == original, f"PiiEntityTypes read back {before!r} after create, expected {original!r}"

    replacement = "SSN,PIN,EMAIL"
    lowered = replacement.lower()
    got = _refusal(
        lambda: chime.update_media_insights_pipeline_configuration(
            Identifier=config_arn, ResourceAccessRoleArn=role_arn, Elements=elements(lowered)
        )
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{lowered}' at "
        "'elements.1.member.amazonTranscribeCallAnalyticsProcessorConfiguration.piiEntityTypes' "
        "failed to satisfy constraint: Member must satisfy regular expression pattern: ^[A-Z_, ]+",
    )
    assert got == expected, f"lower-case update: expected {expected!r}, got {got!r}"
    kept = stored_types()
    assert kept == original, f"the refused update changed PiiEntityTypes to {kept!r}"

    chime.update_media_insights_pipeline_configuration(
        Identifier=config_arn, ResourceAccessRoleArn=role_arn, Elements=elements(replacement)
    )
    deadline = time.monotonic() + 60
    while True:
        after = stored_types()
        if after == replacement or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert after == replacement, (
        f"after the upper-case update PiiEntityTypes is {after!r}, expected {replacement!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
