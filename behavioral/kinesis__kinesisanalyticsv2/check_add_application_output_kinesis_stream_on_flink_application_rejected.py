"""add-application-output-kinesis-stream-on-flink-application-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-application-output-kinesis-stream-on-flink-application-rejected"
GROUP = "rejection"
SERVICES = ["kinesis", "kinesisanalyticsv2"]

FLINK = "FLINK-1_20"
SINK_GROUP = "KinesisSink"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _drop_application(kda, name: str) -> None:
    """Delete the application and wait until it is gone, so its role outlives it."""
    stamp = kda.describe_application(ApplicationName=name)["ApplicationDetail"]["CreateTimestamp"]
    kda.delete_application(ApplicationName=name, CreateTimestamp=stamp)
    deadline = time.monotonic() + 40
    while True:
        try:
            kda.describe_application(ApplicationName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"application {name!r} still exists 40 s after its delete")
        time.sleep(2)


def _create_flink_app(kda, name: str, role_arn: str) -> dict:
    """CreateApplication, retried while the fresh role is not yet assumable by the service."""
    for attempt in range(10):
        try:
            return kda.create_application(
                ApplicationName=name, RuntimeEnvironment=FLINK, ServiceExecutionRole=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["ApplicationDetail"]
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "")
            if "privileges to assume the role" not in text or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Flink application refuses an SQL output whose destination is a Kinesis data stream and
    stays at version 1 with no output; a runtime property naming the stream is then accepted as
    version 2. Scope: only the Flink refusal, since no runtime that takes SQL outputs is creatable.
    """
    kinesis = ctx.client("kinesis")
    kda = ctx.client("kinesisanalyticsv2")
    iam = ctx.client("iam")
    stream = ctx.unique_name("sim2real-xsvc-kdaout-")
    role_name = ctx.unique_name("sim2real-xsvc-kdaout-")
    app = ctx.unique_name("sim2real-xsvc-kdaout-")

    kinesis.create_stream(StreamName=stream, ShardCount=1)
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    kinesis.add_tags_to_stream(StreamName=stream, Tags={"sim2real": CHECK})
    stream_arn = kinesis.describe_stream_summary(
        StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]

    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "kinesisanalytics.amazonaws.com"}}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    created = _create_flink_app(kda, app, role_arn)
    ctx.on_cleanup(_teardown(lambda: _drop_application(kda, app), "ResourceNotFoundException"))
    assert created["ApplicationVersionId"] == 1, (
        f"a new application reports version {created['ApplicationVersionId']!r}, expected 1")

    output = {
        "Name": "DESTINATION_SQL_STREAM",
        "KinesisStreamsOutput": {"ResourceARN": stream_arn},
        "DestinationSchema": {"RecordFormatType": "JSON"},
    }
    code, message = _refusal(lambda: kda.add_application_output(
        ApplicationName=app, CurrentApplicationVersionId=1, Output=output))
    assert code == "InvalidArgumentException", (
        f"AddApplicationOutput on a {FLINK} application answered code {code!r}")
    assert message.startswith("You cannot add sql configuration") and message.endswith(
        "to a Flink application."), (
        f"AddApplicationOutput on a {FLINK} application answered {message!r}, expected the "
        "refusal of an SQL configuration on a Flink application")

    detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    assert detail["ApplicationVersionId"] == 1, (
        f"the refused output moved the application to version {detail['ApplicationVersionId']!r}")
    config = detail.get("ApplicationConfigurationDescription", {})
    assert "SqlApplicationConfigurationDescription" not in config, (
        f"the refused output left an SQL configuration behind: "
        f"{config.get('SqlApplicationConfigurationDescription')!r}")
    code, message = _refusal(lambda: kda.delete_application_output(
        ApplicationName=app, CurrentApplicationVersionId=1, OutputId="1.1"))
    assert code == "InvalidArgumentException", (
        f"DeleteApplicationOutput after the refusal answered code {code!r}")
    assert message.startswith("There are no outputs") and message.endswith(
        "that you would like to delete"), (
        f"DeleteApplicationOutput after the refusal answered {message!r}, expected that the "
        "application has no outputs")

    updated = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=1,
        ApplicationConfigurationUpdate={"EnvironmentPropertyUpdates": {"PropertyGroups": [
            {"PropertyGroupId": SINK_GROUP, "PropertyMap": {"stream.arn": stream_arn}}]}},
    )["ApplicationDetail"]
    assert updated["ApplicationVersionId"] == 2, (
        f"the property update produced version {updated['ApplicationVersionId']!r}, expected 2")

    detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    groups = (detail.get("ApplicationConfigurationDescription", {})
              .get("EnvironmentPropertyDescriptions", {})
              .get("PropertyGroupDescriptions", []))
    sinks = {g["PropertyGroupId"]: g["PropertyMap"] for g in groups}
    live_arn = kinesis.describe_stream_summary(
        StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]
    assert sinks == {SINK_GROUP: {"stream.arn": live_arn}}, (
        f"version 2 holds property groups {sinks!r}, expected the one group naming the stream")
    assert detail["ApplicationVersionId"] == 2, (
        f"a read after the update reports version {detail['ApplicationVersionId']!r}, expected 2")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
