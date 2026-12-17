"""create-snapshot-reserved-prefix-in-any-letter-case-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-snapshot-reserved-prefix-in-any-letter-case-rejected"
GROUP = "enhanced-snapshots"
SERVICES = ["kinesisanalyticsv2"]

_SERVICE_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_TAG = [{"Key": "sim2real", "Value": "reserved-snapshot-prefix"}]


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _make_app(kda, name: str, role_arn: str) -> dict:
    """CreateApplication, retrying only while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return kda.create_application(
                ApplicationName=name,
                RuntimeEnvironment="FLINK-1_20",
                ServiceExecutionRole=role_arn,
                ApplicationConfiguration={"ApplicationSnapshotConfiguration": {
                    "SnapshotsEnabled": False, "SnapshotMode": "ENHANCED_SNAPSHOTS"}},
                Tags=_TAG,
            )["ApplicationDetail"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "assume" not in err.get("Message", ""):
                raise
            if attempt == 7:
                raise
        # IAM propagation of the new role exposes no condition to poll.
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    raise AssertionError("unreachable")


def _drop_app(kda, name: str) -> None:
    """Delete the application and poll until DescribeApplication no longer finds it."""
    created = kda.describe_application(ApplicationName=name)["ApplicationDetail"][
        "CreateTimestamp"]
    kda.delete_application(ApplicationName=name, CreateTimestamp=created)
    deadline = time.monotonic() + 50
    while time.monotonic() < deadline:
        try:
            kda.describe_application(ApplicationName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("application still present 50s after DeleteApplication")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSnapshot refuses a name starting with the reserved SYSTEMSNAPSHOT prefix in any case
    with InvalidArgumentException, while the same word later in a name passes the name rules.
    """
    iam = ctx.client("iam")
    kda = ctx.client("kinesisanalyticsv2")
    role = ctx.unique_name("sim2real-behav-kdarsv-role-")
    app = ctx.unique_name("sim2real-behav-kdarsv-app-")
    suffix = ctx.unique_name("x-")[2:]

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_SERVICE_TRUST, Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of an unexpected form: {role_arn!r}")

    detail = _make_app(kda, app, role_arn)
    ctx.on_cleanup(_teardown(lambda: _drop_app(kda, app), "ResourceNotFoundException"))
    assert detail["ApplicationStatus"] == "READY", (
        f"a new application was {detail['ApplicationStatus']!r}, expected 'READY'")

    # The legal neighbour carries the word after a leading character: it passes the name rules
    # and reaches the application-state rule, which refuses a snapshot of an app not running.
    neighbour = f"x-SystemSnapshot-{suffix}"
    got = _refusal(lambda: kda.create_snapshot(ApplicationName=app, SnapshotName=neighbour))
    assert got == (
        "InvalidApplicationConfigurationException",
        "Application is not in Running state. Please retry when the application is running.",
    ), f"CreateSnapshot with a non-reserved name answered {got!r}"

    for reserved in (f"SYSTEMSNAPSHOT-{suffix}", f"SystemSnapshot-{suffix}",
                     f"systemsnapshot-{suffix}"):
        got = _refusal(lambda n=reserved: kda.create_snapshot(ApplicationName=app, SnapshotName=n))
        assert got == (
            "InvalidArgumentException",
            "SYSTEMSNAPSHOT prefix is not allowed to be used as snapshot name for CreateSnapshot "
            "operation. please retry with a different name.",
        ), f"CreateSnapshot named {reserved!r} answered {got!r}"
        got = _refusal(lambda n=reserved: kda.describe_snapshot(SnapshotName=n))
        assert got == (
            "ResourceNotFoundException",
            f"Snapshot '{reserved}' does not exist for account '{ctx.account}'",
        ), f"DescribeSnapshot after the refused create of {reserved!r} answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
