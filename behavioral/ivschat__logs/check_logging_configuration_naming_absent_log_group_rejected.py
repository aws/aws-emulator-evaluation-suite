"""logging-configuration-naming-absent-log-group-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "logging-configuration-naming-absent-log-group-rejected"
GROUP = "logging"
SERVICES = ["ivschat", "logs"]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _configs_named(ivschat, name: str) -> list:
    """ARNs of every logging configuration in the Region carrying ``name``."""
    arns, token = [], None
    while True:
        page = ivschat.list_logging_configurations(**({"nextToken": token} if token else {}))
        arns += [c["arn"] for c in page["loggingConfigurations"] if c.get("name") == name]
        token = page.get("nextToken")
        if not token:
            return arns


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateLoggingConfiguration naming a CloudWatch Logs group that does not exist is refused
    with ResourceNotFoundException and creates nothing; the same call naming a live group succeeds.
    """
    ivschat = ctx.client("ivschat")
    logs = ctx.client("logs")

    group = ctx.unique_name("sim2real-xsvc-chatlog")
    absent_group = f"{group}-absent"
    refused_name = ctx.unique_name("sim2real-xsvc-chatcfg-refused")

    # Delete whatever the refused call might have created, should it succeed instead.
    def _drop_refused() -> None:
        for arn in _configs_named(ivschat, refused_name):
            ivschat.delete_logging_configuration(identifier=arn)

    ctx.on_cleanup(_drop_refused)
    code, message = _refusal(lambda: ivschat.create_logging_configuration(
        name=refused_name,
        destinationConfiguration={"cloudWatchLogs": {"logGroupName": absent_group}},
        tags={"sim2real": CHECK},
    ))
    assert (code, message) == ("ResourceNotFoundException", f"Resource: {absent_group} not found"), (
        f"naming an absent log group answered {code!r}: {message!r}"
    )
    listed = _configs_named(ivschat, refused_name)
    assert listed == [], f"the refused logging configuration is listed {len(listed)} time(s)"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    made = ivschat.create_logging_configuration(
        name=ctx.unique_name("sim2real-xsvc-chatcfg"),
        destinationConfiguration={"cloudWatchLogs": {"logGroupName": group}},
        tags={"sim2real": CHECK},
    )
    made_arn = made["arn"]
    ctx.on_cleanup(_teardown(lambda: ivschat.delete_logging_configuration(identifier=made_arn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:ivschat:{re.escape(ctx.region)}:{ctx.account}:logging-configuration/"
        r"[a-zA-Z0-9]{12}", made_arn), f"logging configuration ARN has shape {made_arn!r}"
    read = ivschat.get_logging_configuration(identifier=made_arn)
    assert read["destinationConfiguration"] == {"cloudWatchLogs": {"logGroupName": group}}, (
        f"GetLoggingConfiguration destination {read['destinationConfiguration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
