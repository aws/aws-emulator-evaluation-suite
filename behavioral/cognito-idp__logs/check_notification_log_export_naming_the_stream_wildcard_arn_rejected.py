"""notification-log-export-naming-the-stream-wildcard-arn-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notification-log-export-naming-the-stream-wildcard-arn-rejected"
GROUP = "log-export"
SERVICES = ["cognito-idp", "logs"]

_TAG_VALUE = "notification-log-export-arn-form"
# The fixed pattern the model gives LogGroupArn, as the refusal quotes it.
_ARN_TYPE = (r"arn:[\w+=/,.@-]+:[\w+=/,.@-]+:([\w+=/,.@-]*)?:[0-9]+:[\w+=/,.@-]+"
             r"(:[\w+=/,.@-]+)?(:[\w+=/,.@-]+)?")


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
    """``(code, message)`` of a call that must be refused; a success raises with what it returned."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {out!r}")


def _listed_group(logs, name: str) -> dict:
    """The one DescribeLogGroups entry named ``name``, read through every page."""
    found = [g for page in logs.get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=name) for g in page["logGroups"] if g["logGroupName"] == name]
    assert len(found) == 1, f"log group {name!r} listed {len(found)} times"
    return found[0]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CloudWatch Logs publishes a group both as `arn` (ending in the `:*` stream wildcard) and as
    `logGroupArn`; a userNotification export naming the wildcard form is refused and stores nothing,
    while the same export naming `logGroupArn` is kept exactly."""
    idp = ctx.client("cognito-idp")
    logs = ctx.client("logs")

    group = ctx.unique_name("sim2real-xsvc-notearn-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": _TAG_VALUE})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    listed = _listed_group(logs, group)
    wildcard_arn, group_arn = listed["arn"], listed["logGroupArn"]
    assert wildcard_arn == group_arn + ":*", (
        f"the group's arn {wildcard_arn!r} is not its logGroupArn {group_arn!r} plus ':*'")

    # Created after the group, so the pool is deleted before the group it exports to.
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-notearn-pool-"),
        UserPoolTags={"sim2real": _TAG_VALUE},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    def export(arn: str):
        return idp.set_log_delivery_configuration(UserPoolId=pool_id, LogConfigurations=[{
            "EventSource": "userNotification", "LogLevel": "ERROR",
            "CloudWatchLogsConfiguration": {"LogGroupArn": arn}}])

    code, message = _refusal(lambda: export(wildcard_arn))
    assert code == "InvalidParameterException", f"the wildcard-ARN export answered code {code!r}"
    # The message quotes the run's own ARN, which is left ungraded between the fixed head and tail.
    assert message.startswith("1 validation error detected: Value 'arn:") and message.endswith(
        ":*' at 'logConfigurations.1.member.cloudWatchLogsConfiguration.logGroupArn' failed to "
        f"satisfy constraint: Member must satisfy regular expression pattern: {_ARN_TYPE}"), (
        f"the wildcard-ARN export answered {message!r}")
    stored = idp.get_log_delivery_configuration(UserPoolId=pool_id)["LogDeliveryConfiguration"]
    assert stored.get("LogConfigurations", []) == [], (
        f"the refused export left a configuration behind: {stored.get('LogConfigurations')!r}")

    want = [{"EventSource": "userNotification", "LogLevel": "ERROR",
             "CloudWatchLogsConfiguration": {"LogGroupArn": group_arn}}]
    kept = export(group_arn)["LogDeliveryConfiguration"]["LogConfigurations"]
    assert kept == want, f"the export naming logGroupArn returned {kept!r}"
    stored = idp.get_log_delivery_configuration(UserPoolId=pool_id)["LogDeliveryConfiguration"]
    assert stored["LogConfigurations"] == want, (
        f"the pool reads back {stored['LogConfigurations']!r} after the accepted export")

    # Clear the export before the group is deleted.
    idp.set_log_delivery_configuration(UserPoolId=pool_id, LogConfigurations=[])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
