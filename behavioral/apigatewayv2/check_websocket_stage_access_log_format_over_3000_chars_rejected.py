"""websocket-stage-access-log-format-over-3000-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-stage-access-log-format-over-3000-chars-rejected"
GROUP = "limits"
SERVICES = ["apigatewayv2"]

MAX_FORMAT = 3000
TOO_LONG = (
    "The following errors are found in Access Log Format: "
    f"Access log format must be less than or equal to {MAX_FORMAT} characters"
)
MARK = {"sim2real": "websocket-stage-format-limit"}


def _line(length: int) -> str:
    """A tab-separated access log line of ``length`` characters: request id, then route key padding."""
    lead = "$context.requestId\t$context.routeKey\t"
    return lead + "w" * (length - len(lead))


def _error_of(call) -> tuple[str, str]:
    """The refusal ``call`` raises as ``(code, message)``; raises AssertionError if it succeeds."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _swallow_gone(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _arn_for(logs, name: str) -> str:
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
        for entry in page["logGroups"]:
            if entry["logGroupName"] == name:
                return entry["logGroupArn"]
    raise AssertionError(f"DescribeLogGroups does not list the log group {name!r} just created")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A WebSocket API stage refuses an access log format over 3000 characters on create and on
    update: the refused create makes no stage and the refused update leaves the stage unlogged.
    """
    apigw = ctx.client("apigatewayv2")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real/ws-format-limit-")
    logs.create_log_group(logGroupName=group, tags=MARK)
    ctx.on_cleanup(_swallow_gone(lambda: logs.delete_log_group(logGroupName=group),
                                 "ResourceNotFoundException"))
    target = _arn_for(logs, group)

    api_id = apigw.create_api(
        Name=ctx.unique_name("sim2real-wsfmt-"), ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action", Tags=MARK,
    )["ApiId"]
    ctx.on_cleanup(_swallow_gone(lambda: apigw.delete_api(ApiId=api_id), "NotFoundException"))
    stage = "socket"
    long_line = _line(MAX_FORMAT + 1)

    refused = _error_of(lambda: apigw.create_stage(
        ApiId=api_id, StageName=stage, Tags=MARK,
        AccessLogSettings={"DestinationArn": target, "Format": long_line}))
    assert refused == ("BadRequestException", TOO_LONG), (
        f"CreateStage with a {len(long_line)}-character format answered {refused!r}"
    )

    missing = _error_of(lambda: apigw.get_stage(ApiId=api_id, StageName=stage))
    assert missing == ("NotFoundException", "Invalid stage identifier specified"), (
        f"GetStage after the refused create answered {missing!r}, expected the stage to be absent"
    )

    created = apigw.create_stage(ApiId=api_id, StageName=stage, Tags=MARK)
    assert created["StageName"] == stage, (
        f"the same stage without access logging was not created: {created['StageName']!r}"
    )

    on_update = _error_of(lambda: apigw.update_stage(
        ApiId=api_id, StageName=stage,
        AccessLogSettings={"DestinationArn": target, "Format": long_line}))
    assert on_update == ("BadRequestException", TOO_LONG), (
        f"UpdateStage with a {len(long_line)}-character format answered {on_update!r}"
    )

    unchanged = apigw.get_stage(ApiId=api_id, StageName=stage)
    assert "AccessLogSettings" not in unchanged, (
        f"the refused update left access log settings on the stage: "
        f"{unchanged.get('AccessLogSettings', {}).get('Format', '')[:80]!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
