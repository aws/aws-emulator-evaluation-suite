"""apigw-stage-delivery-source-access-log-type-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-stage-delivery-source-access-log-type-rejected"
GROUP = "vended-execution-logs"
SERVICES = ["apigateway", "logs"]

_STAGE = "edge"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; an unexpected success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _quietly(undo, *gone: str):
    """Cleanup running ``undo``; only the listed not-found codes count as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _mock_stage(gw, ctx) -> str:
    """A REST API whose root GET is a MOCK integration, deployed to one stage with logging off."""
    api_id = gw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-exectype-"), tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_quietly(lambda: gw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"a REST API id is 10 lowercase alphanumerics, got one of length {len(api_id)}"
    )
    root = next(r["id"] for r in gw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    gw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    gw.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    gw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    gw.put_integration_response(
        restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": "{}"},
    )
    gw.create_deployment(restApiId=api_id, stageName=_STAGE)
    return api_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A REST API stage is a delivery source only for EXECUTION_LOGS: ACCESS_LOGS is refused as a
    type the source does not offer, while EXECUTION_LOGS passes that gate and is held back only
    by the stage's logging state. Neither refused call leaves a delivery source behind.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-create-log-delivery.html
    """
    gw = ctx.client("apigateway")
    logs = ctx.client("logs")
    api_id = _mock_stage(gw, ctx)
    assert re.fullmatch(r"\d{12}", ctx.account), "the account id in the stage ARN is not 12 digits"
    stage_arn = f"arn:aws:apigateway:{ctx.region}:{ctx.account}:/restapis/{api_id}/stages/{_STAGE}"

    settings = gw.get_stage(restApiId=api_id, stageName=_STAGE).get("methodSettings", {})
    assert settings == {}, f"a fresh stage should carry no method settings, got {settings!r}"

    access_name = ctx.unique_name("sim2real-xsvc-acc-")[:60]
    exec_name = ctx.unique_name("sim2real-xsvc-exe-")[:60]
    for name in (access_name, exec_name):
        ctx.on_cleanup(_quietly(
            lambda n=name: logs.delete_delivery_source(name=n), "ResourceNotFoundException"
        ))

    wrong = _refusal(lambda: logs.put_delivery_source(
        name=access_name, resourceArn=stage_arn, logType="ACCESS_LOGS",
        tags={"sim2real": CHECK},
    ))
    assert wrong == ("ValidationException", "This service is not allowed for this LogSource."), (
        f"ACCESS_LOGS on a REST API stage gave {wrong!r}"
    )

    # The documented type clears the log-type gate and meets the next one: no method logs yet.
    # A created EXECUTION_LOGS source cannot be the control here: it needs stage execution logging,
    # and turning that on needs the account's API Gateway CloudWatch Logs role, an account-level
    # setting a check does not change. So this refusal is the control. The message names this API
    # and account; they are graded as placeholders and the rest of it exactly.
    code, text = _refusal(lambda: logs.put_delivery_source(
        name=exec_name, resourceArn=stage_arn, logType="EXECUTION_LOGS",
        tags={"sim2real": CHECK},
    ))
    right = (code, text.replace(ctx.account, "{account}").replace(api_id, "{api}"))
    held = (
        "ValidationException",
        f"No method under stage {_STAGE} in REST API {{api}} in account {{account}} "
        "has logging enabled",
    )
    assert right == held, f"EXECUTION_LOGS on a stage with logging off gave {right!r}"

    for name in (access_name, exec_name):
        absent = _refusal(lambda n=name: logs.get_delivery_source(name=n))
        assert absent == (
            "ResourceNotFoundException", "Requested Delivery Source does not exist in this account."
        ), f"reading the refused delivery source back gave {absent!r}"

    listed = {
        s["name"]
        for page in logs.get_paginator("describe_delivery_sources").paginate()
        for s in page["deliverySources"]
    }
    leaked = sorted({access_name, exec_name} & listed)
    assert leaked == [], f"refused delivery sources appear in DescribeDeliverySources: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
