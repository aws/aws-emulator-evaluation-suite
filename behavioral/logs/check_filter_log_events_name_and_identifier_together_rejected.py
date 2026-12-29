"""filter-log-events-name-and-identifier-together-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-name-and-identifier-together-rejected"
GROUP = "log-group-selection"
SERVICES = ["logs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's ``not_found`` codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _messages(logs, stream: str, **target) -> list[str]:
    """Every message FilterLogEvents returns for the stream of the named group, following nextToken."""
    found: list[str] = []
    token = None
    while True:
        args = {"logStreamNames": [stream], **target}
        if token:
            args["nextToken"] = token
        page = logs.filter_log_events(**args)
        found.extend(e["message"] for e in page["events"])
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """FilterLogEvents reads a group named by logGroupName or by its ARN in logGroupIdentifier, and
    refuses a request carrying both with ValidationException.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-fleident-")
    stream = "selection-stream"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": int(time.time() * 1000), "message": "selection-event"}],
    )

    listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    mine = [g for g in listed if g["logGroupName"] == group]
    assert len(mine) == 1, f"DescribeLogGroups listed {len(mine)} groups named as created"
    arn = mine[0]["logGroupArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:logs:{re.escape(ctx.region)}:{ctx.account}:log-group:{re.escape(group)}", arn
    ), f"logGroupArn has an unexpected form: {arn!r}"

    # Written events become searchable shortly after PutLogEvents returns.
    deadline = time.monotonic() + max(5.0, min(180.0, (ctx.time_left() or 900.0) - 60))
    while True:
        by_name = _messages(logs, stream, logGroupName=group)
        if by_name == ["selection-event"] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert by_name == ["selection-event"], f"reading by logGroupName returned {by_name!r}"

    by_arn = _messages(logs, stream, logGroupIdentifier=arn)
    assert by_arn == ["selection-event"], f"reading by the ARN in logGroupIdentifier returned {by_arn!r}"

    both = _refusal(lambda: logs.filter_log_events(
        logGroupName=group, logGroupIdentifier=arn, logStreamNames=[stream]))
    assert both == ("ValidationException",
                    "LogGroup name and LogGroup ARN are mutually exclusive parameters."), (
        f"naming the group by both members answered {both!r}"
    )

    by_name_identifier = _messages(logs, stream, logGroupIdentifier=group)
    assert by_name_identifier == ["selection-event"], (
        f"reading by the name in logGroupIdentifier returned {by_name_identifier!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
