"""get-event-cloudfront-scope-on-regional-acl-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-event-cloudfront-scope-on-regional-acl-rejected"
GROUP = "api-security-events"
SERVICES = ["wafv2"]

_GONE = "WAFNonexistentItemException"
_GONE_MSG = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _drop_acl(waf, name: str, acl_id: str) -> None:
    try:
        token = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
        waf.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=token)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetEvent on a regional web ACL looks an event id up only under the REGIONAL scope, where an
    unissued id is missing; the CLOUDFRONT scope refuses the regional ARN itself.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-api-security-monitoring.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-evscope-")
    made = waf.create_web_acl(
        Name=name,
        Scope="REGIONAL",
        DefaultAction={"Allow": {}},
        VisibilityConfig={
            "SampledRequestsEnabled": False,
            "CloudWatchMetricsEnabled": False,
            "MetricName": name.replace("-", ""),
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id, arn = made["Id"], made["ARN"]
    ctx.on_cleanup(lambda: _drop_acl(waf, name, acl_id))
    event_id = str(uuid.uuid4())

    regional = _refusal(lambda: waf.get_event(Scope="REGIONAL", EventId=event_id, WebAclArn=arn))
    assert regional == (_GONE, _GONE_MSG), f"an unissued event id on the web ACL gave {regional!r}"

    got = _refusal(lambda: waf.get_event(Scope="CLOUDFRONT", EventId=event_id, WebAclArn=arn))
    assert got == (
        "WAFInvalidParameterException",
        "Error reason: The ARN isn't valid. A valid ARN begins with arn: and includes other "
        f"information separated by colons or slashes., field: RESOURCE_ARN, parameter: {arn}",
    ), f"GetEvent with the CLOUDFRONT scope on a regional web ACL gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
