"""logging-configuration-log-group-arn-without-wildcard-suffix-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "logging-configuration-log-group-arn-without-wildcard-suffix-rejected"
GROUP = "vended-logs"
SERVICES = ["amp", "logs"]

_SETUP_BUDGET_S = 240
_PATTERN_REFUSAL = (
    "Invalid logGroupArn: Member must satisfy regular expression pattern: "
    r"arn:aws[a-z0-9-]*:logs:[a-z0-9-]+:[0-9]{12}:log-group:[A-Za-z0-9\.\-\_\#/]{1,512}\:\*"
)
_NO_CONFIGURATION = ("ResourceNotFoundException", "Workspace logging configuration not found.")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _budget(ctx, budget_s: float) -> float:
    """``budget_s``, capped so the wait ends while the check still has time for its teardown."""
    left = ctx.time_left()
    return min(budget_s, max(left - 60, left / 2)) if left is not None else budget_s


def _wait_for(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming the last value once ``budget_s`` passes."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _gone(read) -> bool:
    """True once ``read()`` is refused with ResourceNotFoundException."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_and_wait(delete, read, what: str) -> None:
    """Delete, then wait until ``read()`` is not found: AMP refuses a parent's delete meanwhile."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_for(lambda: _gone(read), bool, f"{what} deletion", 240)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A workspace logging configuration refuses the log group ARN in the suffix-less form Logs
    reports as logGroupArn, on create and on update, and accepts the arn form ending in :*.

    Reference: https://docs.aws.amazon.com/prometheus/latest/userguide/CW-logs.html
    """
    amp = ctx.client("amp")
    logs = ctx.client("logs")
    marker = {"sim2real": CHECK}

    log_group = "/aws/vendedlogs/" + ctx.unique_name("sim2real-xsvc-amp-arnform-")
    logs.create_log_group(logGroupName=log_group, tags=marker)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=log_group),
                             "ResourceNotFoundException"))
    described = [g for g in logs.describe_log_groups(logGroupNamePrefix=log_group)["logGroups"]
                 if g["logGroupName"] == log_group]
    assert len(described) == 1, f"DescribeLogGroups returned {len(described)} groups named as created"
    wildcard_arn, bare_arn = described[0]["arn"], described[0]["logGroupArn"]
    assert wildcard_arn == bare_arn + ":*", (
        f"the group's arn is not its logGroupArn plus ':*' (arn ends {wildcard_arn[-6:]!r})"
    )

    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-xsvc-amp-ws-"), tags=marker
    )["workspaceId"]
    ctx.on_cleanup(lambda: _delete_and_wait(
        lambda: amp.delete_workspace(workspaceId=workspace_id),
        lambda: amp.describe_workspace(workspaceId=workspace_id), "workspace",
    ))
    _wait_for(
        lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
        lambda s: s == "ACTIVE", "workspace ACTIVE", _budget(ctx, _SETUP_BUDGET_S),
    )

    refused = _refusal(lambda: amp.create_logging_configuration(
        workspaceId=workspace_id, logGroupArn=bare_arn))
    assert refused == ("ValidationException", _PATTERN_REFUSAL), f"create with no ':*' gave {refused!r}"
    left = _refusal(lambda: amp.describe_logging_configuration(workspaceId=workspace_id))
    assert left == _NO_CONFIGURATION, f"after the refused create, describe gave {left!r}"

    amp.create_logging_configuration(workspaceId=workspace_id, logGroupArn=wildcard_arn)
    ctx.on_cleanup(lambda: _delete_and_wait(
        lambda: amp.delete_logging_configuration(workspaceId=workspace_id),
        lambda: amp.describe_logging_configuration(workspaceId=workspace_id), "logging configuration",
    ))

    def _configuration():
        return amp.describe_logging_configuration(workspaceId=workspace_id)["loggingConfiguration"]

    state = _wait_for(
        lambda: _configuration()["status"]["statusCode"],
        lambda s: s in ("ACTIVE", "CREATION_FAILED"), "logging configuration settled",
        _budget(ctx, _SETUP_BUDGET_S),
    )
    assert state == "ACTIVE", f"logging configuration with the ':*' form ended {state!r}"
    assert _configuration()["logGroupArn"] == wildcard_arn, "the configuration names another group"

    refused = _refusal(lambda: amp.update_logging_configuration(
        workspaceId=workspace_id, logGroupArn=bare_arn))
    assert refused == ("ValidationException", _PATTERN_REFUSAL), f"update with no ':*' gave {refused!r}"
    after = _configuration()
    assert after["status"]["statusCode"] == "ACTIVE", (
        f"after the refused update the configuration is {after['status']['statusCode']!r}"
    )
    assert after["logGroupArn"] == wildcard_arn, "the refused update changed the configured group"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
