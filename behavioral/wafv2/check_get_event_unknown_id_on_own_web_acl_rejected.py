"""get-event-unknown-id-on-own-web-acl-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-event-unknown-id-on-own-web-acl-rejected"
GROUP = "events"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
# Writes are paced at one request per second per account; a fresh web ACL may not resolve at once.
_PACED = ("WAFUnavailableEntityException", "ThrottlingException")
# Both apostrophes are U+2019.
MISSING_MESSAGE = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."


def _paced(fn):
    """Run ``fn``, waiting out entity resolution and write pacing a bounded number of times."""
    delay = 1.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PACED or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is a failure of the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the event read was expected to be refused, yet returned {got!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": metric}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A web ACL with no API Security rule group lists no events, and GetEvent for an event id it
    never produced is refused with WAFNonexistentItemException.
    Only the refusal is graded: no event exists to fetch, so a target refusing every id passes.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-api-security-monitoring.html
    """
    waf = ctx.client("wafv2")
    acl = ctx.unique_name("sim2real-events-")
    summary = _paced(lambda: waf.create_web_acl(
        Name=acl, Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=[],
        VisibilityConfig=_visibility(acl), Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))["Summary"]
    acl_id, acl_arn = summary["Id"], summary["ARN"]

    def _delete() -> None:
        token = waf.get_web_acl(Name=acl, Scope=SCOPE, Id=acl_id)["LockToken"]
        _paced(lambda: waf.delete_web_acl(Name=acl, Scope=SCOPE, Id=acl_id, LockToken=token))

    ctx.on_cleanup(_teardown(_delete, "WAFNonexistentItemException"))

    listed = _paced(lambda: waf.list_events_by_web_acl(Scope=SCOPE, WebAclArn=acl_arn))
    assert listed["Events"] == [], (
        f"a web ACL without an API Security rule group listed events: {listed['Events']!r}"
    )

    event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, acl))
    code, message = _refusal(lambda: _paced(lambda: waf.get_event(
        Scope=SCOPE, EventId=event_id, WebAclArn=acl_arn)))
    assert (code, message) == ("WAFNonexistentItemException", MISSING_MESSAGE), (
        f"GetEvent for an id the web ACL never produced answered {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
