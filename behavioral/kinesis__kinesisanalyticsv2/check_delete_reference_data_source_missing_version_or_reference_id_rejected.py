"""delete-reference-data-source-missing-version-or-reference-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-reference-data-source-missing-version-or-reference-id-rejected"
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


def _missing(member: str) -> str:
    return (f"1 validation error detected: Value null at '{member}' failed to satisfy "
            "constraint: Member must not be null")


def _groups(detail: dict) -> dict:
    found = (detail.get("ApplicationConfigurationDescription", {})
             .get("EnvironmentPropertyDescriptions", {})
             .get("PropertyGroupDescriptions", []))
    return {g["PropertyGroupId"]: g["PropertyMap"] for g in found}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteApplicationReferenceDataSource is refused when CurrentApplicationVersionId or
    ReferenceId is absent; with both present it is refused instead because the application holds
    no reference data source. No refusal changes the version or properties, and an
    UpdateApplication naming that same version then succeeds.
    """
    kinesis = ctx.client("kinesis")
    kda = ctx.client("kinesisanalyticsv2")
    unchecked = ctx.client("kinesisanalyticsv2", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    stream = ctx.unique_name("sim2real-xsvc-kdarefds-")
    role = ctx.unique_name("sim2real-xsvc-kdarefds-")
    app = ctx.unique_name("sim2real-xsvc-kdarefds-")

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

    got = _refused(lambda: unchecked.delete_application_reference_data_source(
        ApplicationName=app, ReferenceId="1.1"))
    assert got == ("ValidationException", _missing("currentApplicationVersionId")), (
        f"the delete with no CurrentApplicationVersionId answered {got!r}")

    got = _refused(lambda: unchecked.delete_application_reference_data_source(
        ApplicationName=app, CurrentApplicationVersionId=1))
    assert got == ("ValidationException", _missing("referenceId")), (
        f"the delete with no ReferenceId answered {got!r}")

    got = _refused(lambda: kda.delete_application_reference_data_source(
        ApplicationName=app, CurrentApplicationVersionId=1, ReferenceId="1.1"))
    assert got == (
        "InvalidArgumentException",
        "There are no References Associated with the Application that you would like to Delete."), (
        f"the complete delete on an application with no reference data answered {got!r}")

    detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    live_arn = kinesis.describe_stream_summary(
        StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]
    assert detail["ApplicationVersionId"] == 1, (
        f"the refused deletes moved the application to version {detail['ApplicationVersionId']!r}")
    assert _groups(detail) == {SOURCE_GROUP: {"stream.arn": live_arn}}, (
        f"after the refused deletes the property groups read {_groups(detail)!r}")

    updated = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=1,
        ApplicationConfigurationUpdate={"EnvironmentPropertyUpdates": {"PropertyGroups": [
            {"PropertyGroupId": SOURCE_GROUP,
             "PropertyMap": {"stream.arn": live_arn, "stream.position": "TRIM_HORIZON"}}]}},
    )["ApplicationDetail"]
    assert updated["ApplicationVersionId"] == 2, (
        f"an update naming version 1 produced version {updated['ApplicationVersionId']!r}")
    detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    assert _groups(detail) == {SOURCE_GROUP: {
        "stream.arn": live_arn, "stream.position": "TRIM_HORIZON"}}, (
        f"version 2 holds property groups {_groups(detail)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
