"""associate-webacl-resource-in-another-region-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-webacl-resource-in-another-region-rejected"
GROUP = "association"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
# Fixed text of the refusal; AWS appends the refused ResourceArn after it.
INVALID_ARN_STEM = (
    "Error reason: The ARN isn't valid. A valid ARN begins with arn: and includes other "
    "information separated by colons or slashes., field: RESOURCE_ARN, parameter: "
)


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


def _pool_resources(waf, acl_arn: str) -> list:
    return waf.list_resources_for_web_acl(WebACLArn=acl_arn, ResourceType="COGNITO_USER_POOL")[
        "ResourceArns"
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Regional web ACL protects only resources in its own Region: AssociateWebACL refuses a user
    pool ARN naming another Region, while the pool's own-Region ARN associates and lists.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/how-aws-waf-works-resources.html
    """
    waf = ctx.client("wafv2")
    idp = ctx.client("cognito-idp")

    acl_name = ctx.unique_name("sim2real-waf-xregion-")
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

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-waf-xregion-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    ctx.on_cleanup(
        _teardown(
            lambda p=pool["Id"]: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException"
        )
    )
    pool_arn = pool["Arn"]
    parts = pool_arn.split(":")
    assert parts[3] == ctx.region and parts[4] == ctx.account, (
        f"user pool ARN region/account fields are {parts[3:5]!r}, expected the run's Region and account"
    )
    # Region literals name only the Region field of a refused ARN; nothing is created or called
    # in that Region.
    other_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    foreign_arn = ":".join(parts[:3] + [other_region] + parts[4:])

    got = _refusal(lambda: waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=foreign_arn))
    code, message = got
    assert code == "WAFInvalidParameterException", (
        f"associating the other-Region pool ARN returned code {code!r}, expected 'WAFInvalidParameterException'"
    )
    assert message.startswith(INVALID_ARN_STEM) and message.endswith(f"parameter: {foreign_arn}"), (
        f"associating the other-Region pool ARN: message {message!r} is not the invalid-ARN text naming the refused ARN"
    )

    before = waf.get_web_acl_for_resource(ResourceArn=pool_arn)
    assert "WebACL" not in before, (
        f"the refused association left a web ACL on the pool: {before.get('WebACL')!r}"
    )
    listed_before = _pool_resources(waf, acl_arn)
    assert listed_before == [], f"the web ACL lists resources after a refused associate: {listed_before!r}"

    _while_unavailable(lambda: waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=pool_arn))
    ctx.on_cleanup(
        _teardown(
            lambda r=pool_arn: waf.disassociate_web_acl(ResourceArn=r), "WAFNonexistentItemException"
        )
    )
    on_pool = _poll(
        lambda: waf.get_web_acl_for_resource(ResourceArn=pool_arn).get("WebACL"),
        lambda v: v is not None,
    )
    assert on_pool["ARN"] == acl_arn, (
        f"GetWebACLForResource on the pool names {on_pool.get('ARN')!r}, expected the check's web ACL"
    )
    listed = _poll(lambda: _pool_resources(waf, acl_arn), lambda v: len(v) > 0)
    assert listed == [pool_arn], (
        f"ListResourcesForWebACL returned {listed!r}, expected only the own-Region pool ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
