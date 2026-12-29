"""list-events-window-spanning-over-a-year-rejected."""
from __future__ import annotations

import datetime as dt

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-events-window-spanning-over-a-year-rejected"
GROUP = "api-security-events"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_DAY = dt.timedelta(days=1)
# 365 days is within one year in every calendar; 366 days and an hour exceeds it in every one.
_WITHIN = 365 * _DAY
_BEYOND = 366 * _DAY + dt.timedelta(hours=1)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but answered {got!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListEvents bounds its TimeWindow by span: a window of 365 days, ending now or long ago, is
    served, and one past a year fails WAFInvalidParameterException.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_ListEvents.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-evwin-")
    summary = waf.create_web_acl(
        Name=name, Scope=_SCOPE, DefaultAction={"Allow": {}}, Rules=[],
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": "evwin"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id = summary["Id"]
    ctx.on_cleanup(_teardown(
        lambda: waf.delete_web_acl(
            Name=name, Scope=_SCOPE, Id=acl_id,
            LockToken=waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"],
        ),
        "WAFNonexistentItemException",
    ))
    acl_arn = summary["ARN"]
    assert acl_arn.endswith(f":{ctx.account}:regional/webacl/{name}/{acl_id}"), (
        f"the web ACL ARN does not name this account, the name and the id: {acl_arn!r}"
    )
    own = [{"Name": "RESOURCE_ARN", "Values": [acl_arn]}]
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)

    def _list(start, end):
        return waf.list_events(Scope=_SCOPE, Filters=own, TimeWindow={"StartTime": start, "EndTime": end})

    # A web ACL created moments ago has no events in any window.
    for start, end in ((now - _WITHIN, now), (now - 3 * _WITHIN, now - 2 * _WITHIN)):
        page = _list(start, end)
        assert page["Events"] == [], (
            f"a {(end - start).days}-day window for a new web ACL answered {len(page['Events'])} events"
        )
        assert "NextMarker" not in page, "an empty page of events still carries a NextMarker"

    got = _refusal(lambda: _list(now - _BEYOND, now))
    assert got == ("WAFInvalidParameterException", "TimeWindow must not span more than 1 year."), (
        f"a window of {_BEYOND} answered {got!r}"
    )
    aged = _refusal(lambda: _list(now - 3 * _WITHIN - _BEYOND, now - 3 * _WITHIN))
    assert aged == got, f"an aged window of {_BEYOND} answered {aged!r}, unlike one ending now"

    # The default window, the past year, is served for the same filter.
    unbounded = waf.list_events(Scope=_SCOPE, Filters=own)
    assert unbounded["Events"] == [], (
        f"the default window for a new web ACL answered {len(unbounded['Events'])} events"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
