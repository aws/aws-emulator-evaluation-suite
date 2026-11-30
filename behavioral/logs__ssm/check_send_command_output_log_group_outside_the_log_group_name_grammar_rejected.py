"""send-command-output-log-group-outside-the-log-group-name-grammar-rejected."""
from __future__ import annotations

import datetime
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-output-log-group-outside-the-log-group-name-grammar-rejected"
GROUP = "cross-service"
SERVICES = ["logs", "ssm"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _commands_targeting(ssm, value: str, since: datetime.datetime) -> list:
    found = []
    pages = ssm.get_paginator("list_commands").paginate(
        Filters=[{"key": "InvokedAfter", "value": since.strftime("%Y-%m-%dT%H:%M:%SZ")}])
    for page in pages:
        found.extend(c for c in page["Commands"]
                     if any(value in t.get("Values", []) for t in c.get("Targets", [])))
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """SendCommand refuses a CloudWatch output log group name with characters a log group cannot
    hold and records no command; a log group name using every punctuation mark allowed is accepted.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-rc-setting-up-cwlogs.html
    """
    logs = ctx.client("logs")
    ssm = ctx.client("ssm")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    stem = ctx.unique_name("sim2real-xsvc-rcname-")
    good = f"/{stem}/out.put_#1"
    logs.create_log_group(logGroupName=good, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=good),
                             "ResourceNotFoundException"))

    bad = f"{stem} out!"
    targets = [{"Key": "tag:sim2real", "Values": [stem]}]

    def send(name):
        return ssm.send_command(
            DocumentName="AWS-RunShellScript", Targets=targets,
            Parameters={"commands": ["echo ready"]},
            CloudWatchOutputConfig={"CloudWatchOutputEnabled": True,
                                    "CloudWatchLogGroupName": name})["Command"]

    code, message = _refusal(lambda: send(bad))
    # The echoed value is the run's own name; only the constraint text around it is graded.
    stable = re.sub(r"^1 validation error detected: Value '.*?' at ",
                    "1 validation error detected: Value <name> at ", message or "")
    assert (code, stable) == ("ValidationException", (
        "1 validation error detected: Value <name> at "
        "'cloudWatchOutputConfig.cloudWatchLogGroupName' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [\\.\\-_/#A-Za-z0-9]+")), (
        f"an output log group name with a space and '!' answered {(code, message)!r}")
    stray = _commands_targeting(ssm, stem, since)
    assert stray == [], f"the refused request recorded commands: {[c['CommandId'] for c in stray]!r}"

    sent = send(good)
    assert _UUID.fullmatch(sent["CommandId"]), f"CommandId {sent['CommandId']!r} is not a UUID"
    assert sent["CloudWatchOutputConfig"] == {
        "CloudWatchOutputEnabled": True, "CloudWatchLogGroupName": good}, (
        f"accepted command echoes {sent['CloudWatchOutputConfig']!r}")
    listed = _commands_targeting(ssm, stem, since)
    assert [c["CommandId"] for c in listed] == [sent["CommandId"]], (
        f"commands targeting the tag: {[c['CommandId'] for c in listed]!r}")
    assert listed[0]["CloudWatchOutputConfig"]["CloudWatchLogGroupName"] == good, (
        f"the listed command names {listed[0]['CloudWatchOutputConfig']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
