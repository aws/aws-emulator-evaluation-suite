"""logging-option-update-naming-an-unknown-option-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "logging-option-update-naming-an-unknown-option-id-rejected"
GROUP = "cloudwatch-logging"
SERVICES = ["kinesisanalyticsv2", "logs"]

FLINK = "FLINK-1_20"
# Well-formed, and never an id this application was given.
STRANGER_ID = "1.99"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _remove_ready_app(kda, app: str) -> None:
    """Delete a never-started application and poll until it no longer describes."""
    stamp = kda.describe_application(ApplicationName=app)["ApplicationDetail"]["CreateTimestamp"]
    kda.delete_application(ApplicationName=app, CreateTimestamp=stamp)
    deadline = time.monotonic() + 50
    while True:
        try:
            kda.describe_application(ApplicationName=app)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("application still describes 50 s after its delete")
        time.sleep(2)


def _new_app(kda, role_arn: str, **params) -> dict:
    """CreateApplication, retried while the fresh role cannot yet be assumed by the service."""
    for attempt in range(10):
        try:
            return kda.create_application(**params, ServiceExecutionRole=role_arn)[
                "ApplicationDetail"]
        except ClientError as exc:
            if "assume the role" not in exc.response["Error"].get("Message", "") or attempt == 9:
                raise
            time.sleep(min(3 * (attempt + 1), 12))
    raise AssertionError("CreateApplication never ran")


def _refused(call) -> ClientError:
    """The error ``call`` raises; a call that succeeds fails the check."""
    try:
        call()
    except ClientError as exc:
        return exc
    raise AssertionError("the update succeeded where a refusal was expected")


def _targets(detail: dict) -> list:
    return [(o.get("CloudWatchLoggingOptionId"), o["LogStreamARN"])
            for o in detail.get("CloudWatchLoggingOptionDescriptions", [])]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudWatchLoggingOptionUpdates entry naming an option id the app lacks is refused with
    InvalidArgumentException, leaving the version and log stream as they were; the same update
    naming the app's own option id then moves it to the second stream.
    """
    kda = ctx.client("kinesisanalyticsv2")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    role = ctx.unique_name("sim2real-xsvc-kdaopt-")
    app = ctx.unique_name("sim2real-xsvc-kdaopt-")
    group = ctx.unique_name("sim2real-xsvc-kdaopt-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    for stream in ("one", "two"):
        logs.create_log_stream(logGroupName=group, logStreamName=stream)
    group_arn = next(g["arn"] for g in logs.describe_log_groups(
        logGroupNamePrefix=group)["logGroups"] if g["logGroupName"] == group)
    base = group_arn[:-2] if group_arn.endswith(":*") else group_arn
    one_arn, two_arn = f"{base}:log-stream:one", f"{base}:log-stream:two"

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, Tags=tag,
                               AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="write-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["logs:DescribeLogStreams", "logs:PutLogEvents"],
            "Resource": [f"{base}:*", one_arn, two_arn]}]}))

    made = _new_app(kda, role_arn, ApplicationName=app, RuntimeEnvironment=FLINK, Tags=tag,
                    CloudWatchLoggingOptions=[{"LogStreamARN": one_arn}])
    ctx.on_cleanup(_teardown(lambda: _remove_ready_app(kda, app), "ResourceNotFoundException"))
    version = made["ApplicationVersionId"]
    own = _targets(made)
    assert [arn for _, arn in own] == [one_arn], (
        f"the new application lists {len(own)} logging option(s), not stream one")
    own_id = own[0][0]
    assert isinstance(own_id, str) and re.fullmatch(r"\d+\.\d+", own_id), (
        "the logging option's CloudWatchLoggingOptionId is not of the form <number>.<number>")
    assert own_id != STRANGER_ID, f"the option id {own_id!r} collides with the probe"

    err = _refused(lambda: kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=version,
        CloudWatchLoggingOptionUpdates=[{
            "CloudWatchLoggingOptionId": STRANGER_ID, "LogStreamARNUpdate": two_arn}]))
    code, msg = err.response["Error"]["Code"], err.response["Error"]["Message"]
    assert code == "InvalidArgumentException", f"the unknown option id answered {code!r}"
    assert msg == (f"The CloudWatchLoggingOptionId '{STRANGER_ID}' that you would like to update "
                   "doesn't exist, please choose correct CloudWatchLoggingOptionId to update."), (
        f"the unknown option id's message is {msg!r}")
    held = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    assert (held["ApplicationVersionId"], _targets(held)) == (version, [(own_id, one_arn)]), (
        f"the refused update left version {held['ApplicationVersionId']!r} and "
        f"{len(_targets(held))} option(s)")

    moved = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=version,
        CloudWatchLoggingOptionUpdates=[{
            "CloudWatchLoggingOptionId": own_id, "LogStreamARNUpdate": two_arn}],
    )["ApplicationDetail"]
    assert moved["ApplicationVersionId"] == version + 1, (
        f"the accepted update moved the version to {moved['ApplicationVersionId']!r}")
    now = _targets(kda.describe_application(ApplicationName=app)["ApplicationDetail"])
    assert now == [(own_id, two_arn)], (
        f"after the accepted update the option reads {len(now)} entries, not its id on stream two")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
