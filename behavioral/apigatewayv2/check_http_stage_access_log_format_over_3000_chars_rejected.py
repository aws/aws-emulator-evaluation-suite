"""http-stage-access-log-format-over-3000-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-stage-access-log-format-over-3000-chars-rejected"
GROUP = "limits"
SERVICES = ["apigatewayv2"]

LIMIT_CHARS = 3000
REFUSAL = (
    "The following errors are found in Access Log Format: "
    f"Access log format must be less than or equal to {LIMIT_CHARS} characters"
)
LABEL = {"sim2real": "http-stage-access-log-format-limit"}


def _format_of(size: int, filler: str) -> str:
    """A single-line access log format of exactly ``size`` characters that names the request id."""
    head = '{"rid":"$context.requestId","pad":"'
    tail = '"}'
    return head + filler * (size - len(head) - len(tail)) + tail


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted instead of refused: {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _group_arn(logs, name: str) -> str:
    pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name)
    for page in pages:
        for group in page["logGroups"]:
            if group["logGroupName"] == name:
                return group["logGroupArn"]
    raise AssertionError(f"log group {name!r} was created but DescribeLogGroups does not list it")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An HTTP API stage refuses an access log format one character over 3000 and keeps no log
    settings, while a format of exactly 3000 characters is stored and read back unchanged.
    """
    apigw = ctx.client("apigatewayv2")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real/http-format-limit-")
    logs.create_log_group(logGroupName=group, tags=LABEL)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    destination = _group_arn(logs, group)

    api_id = apigw.create_api(Name=ctx.unique_name("sim2real-fmt3k-"), ProtocolType="HTTP",
                              Tags=LABEL)["ApiId"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api(ApiId=api_id), "NotFoundException"))
    stage = "edge"
    apigw.create_stage(ApiId=api_id, StageName=stage, Tags=LABEL)

    oversize = _format_of(LIMIT_CHARS + 1, "x")
    got = _refusal(lambda: apigw.update_stage(
        ApiId=api_id, StageName=stage,
        AccessLogSettings={"DestinationArn": destination, "Format": oversize}))
    assert got == ("BadRequestException", REFUSAL), (
        f"a {len(oversize)}-character format answered {got!r}"
    )

    after_refusal = apigw.get_stage(ApiId=api_id, StageName=stage)
    assert "AccessLogSettings" not in after_refusal, (
        f"the refused update left access log settings on the stage: "
        f"{after_refusal.get('AccessLogSettings')!r}"
    )

    at_limit = _format_of(LIMIT_CHARS, "y")
    apigw.update_stage(ApiId=api_id, StageName=stage,
                       AccessLogSettings={"DestinationArn": destination, "Format": at_limit})
    stored = apigw.get_stage(ApiId=api_id, StageName=stage).get("AccessLogSettings")
    assert stored is not None, f"a {LIMIT_CHARS}-character format was accepted but GetStage reports no access log settings"
    assert stored["Format"] == at_limit, (
        f"GetStage returned a {len(stored['Format'])}-character format, expected the "
        f"{len(at_limit)}-character format that was sent"
    )
    assert stored["DestinationArn"] == destination, (
        "GetStage reports a destination other than the log group the stage was given"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
