"""update-application-without-version-or-conditional-token-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-application-without-version-or-conditional-token-rejected"
GROUP = "rejection"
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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the request was expected to be refused, but AWS answered {answer!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateApplication naming neither the current version nor a conditional token is refused
    and leaves version 1 unchanged; the same update naming version 1 then makes version 2.
    """
    kinesis = ctx.client("kinesis")
    kda = ctx.client("kinesisanalyticsv2")
    iam = ctx.client("iam")
    stream = ctx.unique_name("sim2real-xsvc-kdanover-")
    role = ctx.unique_name("sim2real-xsvc-kdanover-")
    app = ctx.unique_name("sim2real-xsvc-kdanover-")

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

    made = _new_app(kda, role_arn, ApplicationName=app)
    ctx.on_cleanup(_teardown(lambda: _remove_app(kda, app), "ResourceNotFoundException"))
    assert made["ApplicationVersionId"] == 1, (
        f"a new application reports version {made['ApplicationVersionId']!r}, expected 1")

    update = {"EnvironmentPropertyUpdates": {"PropertyGroups": [
        {"PropertyGroupId": SOURCE_GROUP, "PropertyMap": {"stream.arn": stream_arn}}]}}
    got = _refused(lambda: kda.update_application(
        ApplicationName=app, ApplicationConfigurationUpdate=update))
    assert got == (
        "InvalidArgumentException",
        "CurrentApplicationVersionId or ConditionalToken parameter should be provided for "
        f"application with RuntimeEnvironment: {RUNTIME}"), (
        f"UpdateApplication with no version and no token answered {got!r}")

    detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    assert detail["ApplicationVersionId"] == 1, (
        f"the refused update moved the application to version {detail['ApplicationVersionId']!r}")
    assert _groups(detail) == {}, (
        f"the refused update left property groups behind: {_groups(detail)!r}")

    updated = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=1,
        ApplicationConfigurationUpdate=update)["ApplicationDetail"]
    assert updated["ApplicationVersionId"] == 2, (
        f"the update naming version 1 produced version {updated['ApplicationVersionId']!r}")

    detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    live_arn = kinesis.describe_stream_summary(
        StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]
    assert detail["ApplicationVersionId"] == 2, (
        f"a read after the update reports version {detail['ApplicationVersionId']!r}, expected 2")
    assert _groups(detail) == {SOURCE_GROUP: {"stream.arn": live_arn}}, (
        f"version 2 holds property groups {_groups(detail)!r}, expected the one naming the stream")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
