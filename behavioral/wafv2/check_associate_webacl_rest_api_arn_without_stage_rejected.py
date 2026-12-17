"""associate-webacl-rest-api-arn-without-stage-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-webacl-rest-api-arn-without-stage-rejected"
GROUP = "association"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
# Fixed text of the refusal; AWS appends the refused ResourceArn after it.
INVALID_ARN_STEM = (
    "Error reason: The ARN isn't valid. A valid ARN begins with arn: and includes other "
    "information separated by colons or slashes., field: RESOURCE_ARN, parameter: "
)
STAGE = "live"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _while_unavailable(fn, attempts: int = 10):
    """Call ``fn``; WAF answers WAFUnavailableEntityException until a new resource propagates."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException":
                raise
            if attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_web_acl(waf, name: str, acl_id: str) -> None:
    """Delete the web ACL with a fresh lock token; a release still settling is retried briefly."""
    for attempt in range(8):
        try:
            token = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in ("WAFAssociatedItemException", "WAFOptimisticLockException") or attempt == 7:
                raise
        time.sleep(min(2.0 * (attempt + 1), 8.0))


def _poll(read, done, budget_s: float = 90.0):
    """Read until ``done(value)``; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached in {budget_s}s; last read {value!r}")
        time.sleep(2.0)


def _stage_resources(waf, acl_arn: str) -> list:
    return waf.list_resources_for_web_acl(WebACLArn=acl_arn, ResourceType="API_GATEWAY")[
        "ResourceArns"
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateWebACL refuses a REST API ARN that stops before /stages/<name>: WAF protects a stage,
    so the bare API ARN is invalid while the same API's stage ARN associates and lists.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_AssociateWebACL.html
    """
    waf = ctx.client("wafv2")
    apigw = ctx.client("apigateway")

    acl_name = ctx.unique_name("sim2real-waf-stageless-")
    acl = waf.create_web_acl(
        Name=acl_name,
        Scope=SCOPE,
        DefaultAction={"Allow": {}},
        Rules=[],
        VisibilityConfig={
            "SampledRequestsEnabled": False,
            "CloudWatchMetricsEnabled": False,
            "MetricName": acl_name.replace("-", ""),
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda n=acl_name, i=acl["Id"]: _drop_web_acl(waf, n, i))
    acl_arn = acl["ARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:wafv2:{re.escape(ctx.region)}:{ctx.account}:regional/webacl/"
        rf"{re.escape(acl_name)}/{re.escape(acl['Id'])}",
        acl_arn,
    ), f"CreateWebACL returned an ARN of unexpected form: {acl_arn!r}"
    partition = acl_arn.split(":")[1]

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-waf-stageless-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi returned id {api_id!r}"
    ctx.on_cleanup(
        _teardown(lambda a=api_id: apigw.delete_rest_api(restApiId=a), "NotFoundException")
    )
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(
        restApiId=api_id,
        resourceId=root,
        httpMethod="GET",
        type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.create_deployment(restApiId=api_id, stageName=STAGE)

    api_arn = f"arn:{partition}:apigateway:{ctx.region}::/restapis/{api_id}"
    stage_arn = f"{api_arn}/stages/{STAGE}"

    got = _refusal(lambda: waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=api_arn))
    code, message = got
    assert code == "WAFInvalidParameterException", (
        f"associating the stageless REST API ARN returned code {code!r}, expected 'WAFInvalidParameterException'"
    )
    assert message.startswith(INVALID_ARN_STEM) and message.endswith(f"parameter: {api_arn}"), (
        f"associating the stageless REST API ARN: message {message!r} is not the invalid-ARN text naming the refused ARN"
    )

    before = waf.get_web_acl_for_resource(ResourceArn=stage_arn)
    assert "WebACL" not in before, (
        f"the refused association left a web ACL on the stage: {before.get('WebACL')!r}"
    )
    listed_before = _stage_resources(waf, acl_arn)
    assert listed_before == [], f"the web ACL lists resources after a refused associate: {listed_before!r}"

    _while_unavailable(lambda: waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn))
    ctx.on_cleanup(
        _teardown(
            lambda r=stage_arn: waf.disassociate_web_acl(ResourceArn=r), "WAFNonexistentItemException"
        )
    )
    on_stage = _poll(
        lambda: waf.get_web_acl_for_resource(ResourceArn=stage_arn).get("WebACL"),
        lambda v: v is not None,
    )
    assert on_stage["ARN"] == acl_arn, (
        f"GetWebACLForResource on the stage names {on_stage.get('ARN')!r}, expected the check's web ACL"
    )
    listed = _poll(lambda: _stage_resources(waf, acl_arn), lambda v: len(v) > 0)
    assert listed == [stage_arn], (
        f"ListResourcesForWebACL returned {listed!r}, expected exactly the stage ARN and never the API ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
