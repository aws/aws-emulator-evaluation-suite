"""custom-checkpoint-interval-update-reads-back-and-keeps-the-stream-property."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-checkpoint-interval-update-reads-back-and-keeps-the-stream-property"
GROUP = "checkpointing"
SERVICES = ["kinesis", "kinesisanalyticsv2"]

RUNTIME = "FLINK-1_20"
SOURCE_GROUP = "SourceStream"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_app(kda, name: str) -> None:
    """Delete the application, then poll until it no longer describes, so its role outlives it."""
    stamp = kda.describe_application(ApplicationName=name)["ApplicationDetail"]["CreateTimestamp"]
    kda.delete_application(ApplicationName=name, CreateTimestamp=stamp)
    deadline = time.monotonic() + 60
    while True:
        try:
            kda.describe_application(ApplicationName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"application {name!r} still describes 60 s after its delete")
        time.sleep(2)


def _new_app(kda, role_arn: str, **params) -> dict:
    """CreateApplication, retried while the new role is not yet assumable by the service."""
    for attempt in range(10):
        try:
            return kda.create_application(
                RuntimeEnvironment=RUNTIME, ServiceExecutionRole=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}], **params)["ApplicationDetail"]
        except ClientError as exc:
            if "privileges to assume the role" not in exc.response["Error"].get("Message", "") \
                    or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("CreateApplication was never attempted")


def _groups(detail: dict) -> dict:
    found = (detail.get("ApplicationConfigurationDescription", {})
             .get("EnvironmentPropertyDescriptions", {})
             .get("PropertyGroupDescriptions", []))
    return {g["PropertyGroupId"]: g["PropertyMap"] for g in found}


def _checkpointing(detail: dict) -> dict:
    return detail["ApplicationConfigurationDescription"][
        "FlinkApplicationConfigurationDescription"]["CheckpointConfigurationDescription"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CUSTOM checkpoint update with only an interval mints the next version, reads back with
    that interval, and leaves the property group naming the Kinesis stream as it was.
    """
    kinesis = ctx.client("kinesis")
    kda = ctx.client("kinesisanalyticsv2")
    iam = ctx.client("iam")
    stream = ctx.unique_name("sim2real-xsvc-kdackpt-")
    role = ctx.unique_name("sim2real-xsvc-kdackpt-")
    app = ctx.unique_name("sim2real-xsvc-kdackpt-")

    kinesis.create_stream(StreamName=stream, ShardCount=1)
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    kinesis.add_tags_to_stream(StreamName=stream, Tags={"sim2real": CHECK})
    stream_arn = kinesis.describe_stream_summary(
        StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]
    arn_shape = re.fullmatch(
        rf"arn:(aws[a-z-]*):kinesis:{re.escape(ctx.region)}:{re.escape(ctx.account)}:stream/"
        rf"{re.escape(stream)}", stream_arn)
    assert arn_shape, (
        f"DescribeStreamSummary reports a {len(stream_arn)}-character stream ARN that is not "
        "arn:<partition>:kinesis:<region>:<account>:stream/<name>")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"}}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    made = _new_app(kda, role_arn, ApplicationName=app, ApplicationConfiguration={
        "EnvironmentProperties": {"PropertyGroups": [
            {"PropertyGroupId": SOURCE_GROUP, "PropertyMap": {"stream.arn": stream_arn}}]}})
    ctx.on_cleanup(_teardown(lambda: _remove_app(kda, app), "ResourceNotFoundException"))
    assert made["ApplicationVersionId"] == 1, (
        f"a new application reports version {made['ApplicationVersionId']!r}, expected 1")
    before = _checkpointing(kda.describe_application(ApplicationName=app)["ApplicationDetail"])
    assert before == {
        "ConfigurationType": "DEFAULT", "CheckpointingEnabled": True,
        "CheckpointInterval": 60000, "MinPauseBetweenCheckpoints": 5000}, (
        f"a new application checkpoints with {before!r}")

    updated = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=1,
        ApplicationConfigurationUpdate={"FlinkApplicationConfigurationUpdate": {
            "CheckpointConfigurationUpdate": {
                "ConfigurationTypeUpdate": "CUSTOM", "CheckpointIntervalUpdate": 15000}}},
    )["ApplicationDetail"]
    assert updated["ApplicationVersionId"] == 2, (
        f"the checkpoint update produced version {updated['ApplicationVersionId']!r}, expected 2")

    detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    after = _checkpointing(detail)
    assert after == {
        "ConfigurationType": "CUSTOM", "CheckpointingEnabled": True,
        "CheckpointInterval": 15000, "MinPauseBetweenCheckpoints": 5000}, (
        f"after the CUSTOM update the application checkpoints with {after!r}")
    assert detail["ApplicationVersionId"] == 2, (
        f"a read after the update reports version {detail['ApplicationVersionId']!r}, expected 2")
    live_arn = kinesis.describe_stream_summary(
        StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]
    assert _groups(detail) == {SOURCE_GROUP: {"stream.arn": live_arn}}, (
        f"the checkpoint update changed the property groups to {_groups(detail)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
