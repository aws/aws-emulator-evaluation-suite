"""cookie-match-pattern-naming-two-selectors-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cookie-match-pattern-naming-two-selectors-rejected"
GROUP = "validation"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_VIS = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False, "MetricName": "cookieacl"}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, but it should have been refused: {result!r}")


def _rules(pattern):
    return [{
        "Name": "cookie-rule",
        "Priority": 0,
        "Statement": {"ByteMatchStatement": {
            "SearchString": b"blocked",
            "FieldToMatch": {"Cookies": {"MatchPattern": pattern, "MatchScope": "VALUE",
                                         "OversizeHandling": "NO_MATCH"}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PositionalConstraint": "EXACTLY",
        }},
        "Action": {"Count": {}},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": "cookierule"},
    }]


def _delete_acl(w, name, acl_id):
    """Delete with a fresh lock token, retrying a lock conflict a bounded number of times."""
    for attempt in range(5):
        try:
            token = w.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
            w.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFOptimisticLockException" or attempt == 4:
                raise
            time.sleep(2.0 * (attempt + 1))


def _stored_pattern(w, name, acl_id):
    got = w.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)
    stmt = got["WebACL"]["Rules"][0]["Statement"]["ByteMatchStatement"]
    return stmt["FieldToMatch"]["Cookies"]["MatchPattern"], got["LockToken"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A cookie match pattern takes exactly one of All, IncludedCookies and ExcludedCookies: one
    naming two is refused and leaves the stored pattern as it was, and either one alone is accepted.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_CookieMatchPattern.html
    """
    w = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-ckp-")
    summary = w.create_web_acl(Name=name, Scope=SCOPE, DefaultAction={"Allow": {}},
                               Rules=_rules({"IncludedCookies": ["session"]}), VisibilityConfig=_VIS,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(w, name, summary["Id"]))
    assert re.fullmatch(_UUID, summary["Id"]), f"web ACL Id is not a UUID: {summary['Id']!r}"
    arn = f"arn:aws:wafv2:{ctx.region}:{ctx.account}:regional/webacl/{name}/{summary['Id']}"
    assert summary["ARN"] == arn, f"web ACL ARN is {summary['ARN']!r}, expected {arn!r}"

    pattern, token = _stored_pattern(w, name, summary["Id"])
    assert isinstance(token, str) and token, f"lock token is not a non-empty string: {token!r}"
    assert pattern == {"IncludedCookies": ["session"]}, f"stored pattern after create is {pattern!r}"

    both = {"All": {}, "IncludedCookies": ["session"]}
    got = _refusal(lambda: w.update_web_acl(
        Name=name, Scope=SCOPE, Id=summary["Id"], LockToken=token, DefaultAction={"Allow": {}},
        Rules=_rules(both), VisibilityConfig=_VIS))
    expected = (
        "WAFInvalidParameterException",
        "Error reason: EXACTLY_ONE_CONDITION_REQUIRED, field: COOKIE_MATCH_PATTERN, "
        "parameter: CookieMatchPattern",
    )
    assert got == expected, f"a pattern naming All and IncludedCookies answered {got!r}, expected {expected!r}"

    unchanged, token_after = _stored_pattern(w, name, summary["Id"])
    assert unchanged == {"IncludedCookies": ["session"]}, f"a refused update stored {unchanged!r}"
    assert token_after == token, "a refused update changed the web ACL's lock token"

    # Dropping the second selector makes the same update legal with the same lock token.
    w.update_web_acl(Name=name, Scope=SCOPE, Id=summary["Id"], LockToken=token,
                     DefaultAction={"Allow": {}}, Rules=_rules({"All": {}}), VisibilityConfig=_VIS)
    final, _ = _stored_pattern(w, name, summary["Id"])
    assert final == {"All": {}}, f"stored pattern after the legal update is {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
