"""list-events-by-web-acl-truncated-arn-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-events-by-web-acl-truncated-arn-rejected"
GROUP = "events"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
# A new web ACL can briefly be unresolvable, and WAF paces writes per account.
_TRANSIENT = ("WAFUnavailableEntityException", "ThrottlingException")


def _with_backoff(call):
    """Run ``call``, retrying only the transient codes, at most six times."""
    pause = 1.0
    for attempt in range(6):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _TRANSIENT or attempt == 5:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("retry loop ended without an answer")


def _refused(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


_NOT_AN_ARN = ("Error reason: The ARN isn't valid. A valid ARN begins with arn: and includes "
               "other information separated by colons or slashes., field: RESOURCE_ARN, "
               "parameter: ")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListEventsByWebACL lists an owned web ACL's events by its full ARN; the same ARN cut to 19
    characters (under the 20-character minimum) or to 20 is refused as an ARN that does not parse.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_ListEventsByWebACL.html
    """
    waf = ctx.client("wafv2")
    unchecked = ctx.client("wafv2", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-evarn-")
    created = _with_backoff(lambda: waf.create_web_acl(
        Name=name, Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=[],
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": "evarn"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))["Summary"]
    acl_id, acl_arn = created["Id"], created["ARN"]
    assert re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", acl_id), (
        f"CreateWebACL returned an Id off its pattern: {acl_id!r}"
    )
    assert re.fullmatch(
        rf"arn:[^:]+:wafv2:{re.escape(ctx.region)}:{ctx.account}:regional/webacl/"
        rf"{re.escape(name)}/{re.escape(acl_id)}", acl_arn), (
        f"CreateWebACL returned an ARN off its form: {acl_arn!r}"
    )

    def _remove(acl_id=acl_id) -> None:
        lock = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
        _with_backoff(lambda: waf.delete_web_acl(
            Name=name, Scope=SCOPE, Id=acl_id, LockToken=lock))

    ctx.on_cleanup(_teardown(_remove, "WAFNonexistentItemException"))

    listed = _with_backoff(lambda: waf.list_events_by_web_acl(Scope=SCOPE, WebAclArn=acl_arn))
    assert listed["Events"] == [], f"the owned web ACL listed events: {listed['Events']!r}"

    short = acl_arn[:19]
    got = _refused(lambda: unchecked.list_events_by_web_acl(Scope=SCOPE, WebAclArn=short))
    assert got == ("WAFInvalidParameterException", f"{_NOT_AN_ARN}{short}"), (
        f"a 19-character WebAclArn answered {got!r}"
    )

    at_minimum = acl_arn[:20]
    got = _refused(lambda: unchecked.list_events_by_web_acl(Scope=SCOPE, WebAclArn=at_minimum))
    assert got == ("WAFInvalidParameterException", f"{_NOT_AN_ARN}{at_minimum}"), (
        f"a 20-character WebAclArn prefix answered {got!r}"
    )

    after = waf.list_events_by_web_acl(Scope=SCOPE, WebAclArn=acl_arn)
    assert after["Events"] == [], f"the full ARN listed events after the refusals: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
