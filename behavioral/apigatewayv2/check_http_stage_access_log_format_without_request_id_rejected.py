"""http-stage-access-log-format-without-request-id-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-stage-access-log-format-without-request-id-rejected"
GROUP = "validation"
SERVICES = ["apigatewayv2"]

WITHOUT_ID = "$context.httpMethod $context.routeKey $context.status"
WITH_EXTENDED_ID = WITHOUT_ID + " $context.extendedRequestId"
MISSING_ID = (
    "The following errors are found in Access Log Format: Access Log format must include either "
    f"$context.requestId or $context.extendedRequestId : '{WITHOUT_ID}'"
)
NOTE = {"sim2real": "http-stage-format-request-id"}


def _rejection(op) -> tuple[str, str]:
    """``(code, message)`` from the ClientError ``op`` raises; success is an AssertionError."""
    try:
        out = op()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was not refused; it returned {out!r}")


def _ignore_missing(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _log_group_arn(logs, name: str) -> str:
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
        match = [g["logGroupArn"] for g in page["logGroups"] if g["logGroupName"] == name]
        if match:
            return match[0]
    raise AssertionError(f"the log group {name!r} is missing from DescribeLogGroups")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An HTTP API stage whose access log format names no request id is refused at create and not
    stored; the same format carrying $context.extendedRequestId instead is accepted as the id.
    """
    apigw = ctx.client("apigatewayv2")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real/http-format-rid-")
    logs.create_log_group(logGroupName=group, tags=NOTE)
    ctx.on_cleanup(_ignore_missing(lambda: logs.delete_log_group(logGroupName=group),
                                   "ResourceNotFoundException"))
    arn = _log_group_arn(logs, group)

    api_id = apigw.create_api(Name=ctx.unique_name("sim2real-fmtrid-"), ProtocolType="HTTP",
                              Tags=NOTE)["ApiId"]
    ctx.on_cleanup(_ignore_missing(lambda: apigw.delete_api(ApiId=api_id), "NotFoundException"))
    stage = "audit"

    denied = _rejection(lambda: apigw.create_stage(
        ApiId=api_id, StageName=stage, Tags=NOTE,
        AccessLogSettings={"DestinationArn": arn, "Format": WITHOUT_ID}))
    assert denied == ("BadRequestException", MISSING_ID), (
        f"a format without $context.requestId answered {denied!r}"
    )

    stages, token = [], None
    while True:
        page = apigw.get_stages(ApiId=api_id, **({"NextToken": token} if token else {}))
        stages += [s["StageName"] for s in page["Items"]]
        token = page.get("NextToken")
        if not token:
            break
    assert stage not in stages, f"the refused create still left stage {stage!r}: GetStages {stages!r}"

    apigw.create_stage(ApiId=api_id, StageName=stage, Tags=NOTE,
                       AccessLogSettings={"DestinationArn": arn, "Format": WITH_EXTENDED_ID})
    settings = apigw.get_stage(ApiId=api_id, StageName=stage).get("AccessLogSettings")
    assert settings is not None, "the stage created with $context.extendedRequestId reports no access log settings"
    assert settings["Format"] == WITH_EXTENDED_ID, (
        f"GetStage returned format {settings['Format']!r}, expected {WITH_EXTENDED_ID!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
