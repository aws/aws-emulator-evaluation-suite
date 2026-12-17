"""stale-lock-token-update-rejected-and-audited-with-its-error."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stale-lock-token-update-rejected-and-audited-with-its-error"
GROUP = "audit"
SERVICES = ["cloudtrail", "wafv2"]

_AUDIT_BUDGET_S = 1200.0
_AUDIT_POLL_MAX_S = 20.0
_PAGE_CAP = 20
_STALE_MESSAGE = (
    "AWS WAF couldn’t save your changes because someone changed the resource after you "
    "started to edit it. Reapply your changes."
)


def _vis(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False, "MetricName": metric}


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the stale-token update was accepted: {result!r}")


def _remove_acl(waf, name: str, acl_id: str) -> None:
    """Delete the web ACL holding a fresh lock token; already gone is fine."""
    for attempt in range(6):
        try:
            lock = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=lock)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFOptimisticLockException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _history(ct, acl_id: str, since: datetime.datetime) -> list[dict]:
    """UpdateWebACL records since ``since`` whose request parameters name ``acl_id``."""
    out, nxt = [], None
    for _ in range(_PAGE_CAP):
        args = {
            "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": "UpdateWebACL"}],
            "StartTime": since,
            "MaxResults": 50,
        }
        if nxt:
            args["NextToken"] = nxt
        resp = ct.lookup_events(**args)
        for event in resp.get("Events", []):
            body = json.loads(event["CloudTrailEvent"])
            if (body.get("requestParameters") or {}).get("id") == acl_id:
                out.append(body)
        nxt = resp.get("NextToken")
        if not nxt:
            break
    return out


@tags(
    "axis:rejection", "cap:c2", "concern:eventing", "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """An UpdateWebACL holding a superseded lock token is refused with WAFOptimisticLockException,
    changes nothing, and CloudTrail audits it with that error code and no nextLockToken.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/understanding-waf-entries.html
    """
    waf = ctx.client("wafv2")
    ct = ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-xsvc-acl-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    summary = waf.create_web_acl(
        Name=name, Scope="REGIONAL", DefaultAction={"Allow": {}},
        Description="stale token baseline", VisibilityConfig=_vis(name),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id = summary["Id"]
    ctx.on_cleanup(lambda n=name, i=acl_id: _remove_acl(waf, n, i))
    first_token = summary["LockToken"]

    rotated = waf.update_web_acl(
        Name=name, Scope="REGIONAL", Id=acl_id, DefaultAction={"Allow": {}},
        Description="stale token first write", VisibilityConfig=_vis(name),
        LockToken=first_token,
    )["NextLockToken"]

    got = _refusal(lambda: waf.update_web_acl(
        Name=name, Scope="REGIONAL", Id=acl_id, DefaultAction={"Block": {}},
        Description="stale token lost write", VisibilityConfig=_vis(name),
        LockToken=first_token,
    ))
    assert got == ("WAFOptimisticLockException", _STALE_MESSAGE), (
        f"a superseded lock token was answered {got!r}"
    )

    held = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)
    assert held["WebACL"]["Description"] == "stale token first write", (
        f"the refused update changed the description to {held['WebACL'].get('Description')!r}"
    )
    assert "Allow" in held["WebACL"]["DefaultAction"], (
        f"the refused update changed the default action to {held['WebACL']['DefaultAction']!r}"
    )
    assert held["LockToken"] == rotated, (
        f"the refused update moved the lock token to {held['LockToken']!r}"
    )

    waf.update_web_acl(
        Name=name, Scope="REGIONAL", Id=acl_id, DefaultAction={"Block": {}},
        Description="stale token lost write", VisibilityConfig=_vis(name),
        LockToken=rotated,
    )
    after = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["WebACL"]
    assert "Block" in after["DefaultAction"], (
        f"the same update with the current token left {after['DefaultAction']!r}"
    )

    left = ctx.time_left() or _AUDIT_BUDGET_S
    deadline = time.monotonic() + min(_AUDIT_BUDGET_S, max(0.0, left - 90))
    polls = 0
    records = _history(ct, acl_id, since)
    while len(records) < 3 and time.monotonic() < deadline:
        # backs off from 2 s: event history is rate limited and records land in minutes
        time.sleep(min(_AUDIT_POLL_MAX_S, 2.0 * 1.5 ** polls))
        polls += 1
        records = _history(ct, acl_id, since)
    assert len(records) == 3, (
        f"expected three audited UpdateWebACL calls for the web ACL, found {len(records)}: {records!r}"
    )
    refused = [r for r in records if "errorCode" in r]
    assert len(refused) == 1, f"expected one refused update in the audit, found {refused!r}"
    bad = refused[0]
    assert bad["errorCode"] == "WAFOptimisticLockException", bad["errorCode"]
    assert bad["requestParameters"].get("lockToken") == first_token, (
        f"the refused record holds lockToken {bad['requestParameters'].get('lockToken')!r}"
    )
    assert not (bad.get("responseElements") or {}).get("nextLockToken"), (
        f"the refused update was audited with a next token: {bad.get('responseElements')!r}"
    )
    sent = sorted(r["requestParameters"].get("lockToken") for r in records if "errorCode" not in r)
    assert sent == sorted([first_token, rotated]), (
        f"the accepted updates were audited with lock tokens {sent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
