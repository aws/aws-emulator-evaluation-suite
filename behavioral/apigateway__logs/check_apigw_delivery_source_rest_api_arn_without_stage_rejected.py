"""apigw-delivery-source-rest-api-arn-without-stage-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-delivery-source-rest-api-arn-without-stage-rejected"
GROUP = "vended-execution-logs"
SERVICES = ["apigateway", "logs"]

_LIVE = "blue"
_NEVER = "green"


def _code_and_message(call) -> tuple[str, str]:
    """What a refused call answered; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was accepted, expected a refusal: {answer!r}")


def _unless_gone(delete, code: str):
    """Teardown that tolerates only ``code`` (already deleted) and raises on anything else."""

    def _go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return _go


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CloudWatch Logs takes an API Gateway execution-log source only as a stage ARN, resolved live:
    the bare REST API ARN is refused, an undeployed or deleted stage is not found, and a deployed
    stage reaches its logging prerequisite. No refused call leaves a delivery source.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-create-log-delivery.html
    """
    gw = ctx.client("apigateway")
    logs = ctx.client("logs")

    api_id = gw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-arnform-"), tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_unless_gone(lambda: gw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"a REST API id is 10 lowercase alphanumerics, got one of length {len(api_id)}"
    )
    assert re.fullmatch(r"\d{12}", ctx.account), "the account id in the stage ARN is not 12 digits"
    root_id = [i["id"] for i in gw.get_resources(restApiId=api_id)["items"] if i["path"] == "/"][0]
    gw.put_method(restApiId=api_id, resourceId=root_id, httpMethod="GET", authorizationType="NONE")
    gw.put_integration(
        restApiId=api_id, resourceId=root_id, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    gw.create_deployment(restApiId=api_id, stageName=_LIVE)

    api_arn = f"arn:aws:apigateway:{ctx.region}:{ctx.account}:/restapis/{api_id}"
    live_arn = f"{api_arn}/stages/{_LIVE}"
    never_arn = f"{api_arn}/stages/{_NEVER}"
    names = [ctx.unique_name(f"sim2real-xsvc-src{i}-")[:60] for i in range(4)]
    for n in names:
        ctx.on_cleanup(_unless_gone(
            lambda n=n: logs.delete_delivery_source(name=n), "ResourceNotFoundException"
        ))

    def attempt(name: str, arn: str) -> tuple[str, str]:
        return _code_and_message(lambda: logs.put_delivery_source(
            name=name, resourceArn=arn, logType="EXECUTION_LOGS", tags={"sim2real": CHECK},
        ))

    bare = attempt(names[0], api_arn)
    assert bare == (
        "ValidationException", "This resource is not allowed for this LogType. Valid options are [stages]"
    ), f"the REST API ARN without a stage gave {bare!r}"

    missing = ("ResourceNotFoundException", "Invalid stage identifier specified")
    undeployed = attempt(names[1], never_arn)
    assert undeployed == missing, f"a stage ARN naming an undeployed stage gave {undeployed!r}"

    # The deployed stage resolves: the call gets past the stage lookup to the logging prerequisite.
    # A created source cannot be the control here: it needs stage execution logging, and turning
    # that on needs the account's API Gateway CloudWatch Logs role, an account-level setting a check
    # does not change. So this refusal nearest to success is the control, its message pinned.
    # The message names this API and account; they are graded as placeholders, the rest exactly.
    code, text = attempt(names[2], live_arn)
    resolved = (code, text.replace(ctx.account, "{account}").replace(api_id, "{api}"))
    assert resolved == (
        "ValidationException",
        f"No method under stage {_LIVE} in REST API {{api}} in account {{account}} "
        "has logging enabled",
    ), f"the deployed stage's ARN gave {resolved!r}"

    gw.delete_stage(restApiId=api_id, stageName=_LIVE)
    gone = _code_and_message(lambda: gw.get_stage(restApiId=api_id, stageName=_LIVE))
    assert gone == ("NotFoundException", "Invalid stage identifier specified"), (
        f"reading the deleted stage gave {gone!r}"
    )
    after_delete = attempt(names[3], live_arn)
    assert after_delete == missing, f"the deleted stage's ARN gave {after_delete!r}"

    for n in names:
        absent = _code_and_message(lambda n=n: logs.get_delivery_source(name=n))
        assert absent == (
            "ResourceNotFoundException", "Requested Delivery Source does not exist in this account."
        ), f"a refused delivery source read back as {absent!r}"

    listed = {
        src["name"]
        for page in logs.get_paginator("describe_delivery_sources").paginate()
        for src in page["deliverySources"]
    }
    stray = [n for n in names if n in listed]
    assert stray == [], f"{len(stray)} refused delivery source(s) appear in the account's listing"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
