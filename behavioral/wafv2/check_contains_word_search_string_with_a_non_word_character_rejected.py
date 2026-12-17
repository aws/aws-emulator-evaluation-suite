"""contains-word-search-string-with-a-non-word-character-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "contains-word-search-string-with-a-non-word-character-rejected"
GROUP = "validation"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, but it should have been refused: {result!r}")


def _statement(search, constraint):
    return {"ByteMatchStatement": {
        "SearchString": search.encode(),
        "FieldToMatch": {"SingleHeader": {"Name": "x-client-kind"}},
        "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}],
        "PositionalConstraint": constraint,
    }}


def _rules(search, constraint):
    return [{
        "Name": "word-rule",
        "Priority": 0,
        "Statement": _statement(search, constraint),
        "Action": {"Block": {}},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": "wordrule"},
    }]


_VIS = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False, "MetricName": "wordacl"}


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


def _acl_names(w):
    names, marker = set(), None
    while True:
        kw = {"Scope": SCOPE, "Limit": 100}
        if marker:
            kw["NextMarker"] = marker
        page = w.list_web_acls(**kw)
        names.update(a["Name"] for a in page.get("WebACLs", []))
        marker = page.get("NextMarker")
        if not marker or not page.get("WebACLs"):
            return names


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CONTAINS_WORD refuses a search string holding a character other than a letter, digit or
    underscore, on create and on update, and a refused update leaves the stored rule as it was.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_ByteMatchStatement.html
    """
    w = ctx.client("wafv2")
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    # Positive control: the word with an underscore is a legal CONTAINS_WORD search string.
    name = ctx.unique_name("sim2real-cwv-")
    summary = w.create_web_acl(Name=name, Scope=SCOPE, DefaultAction={"Allow": {}},
                               Rules=_rules("bad_bot", "CONTAINS_WORD"), VisibilityConfig=_VIS,
                               Tags=tags_)["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(w, name, summary["Id"]))
    assert re.fullmatch(_UUID, summary["Id"]), f"web ACL Id is not a UUID: {summary['Id']!r}"
    arn = f"arn:aws:wafv2:{ctx.region}:{ctx.account}:regional/webacl/{name}/{summary['Id']}"
    assert summary["ARN"] == arn, f"web ACL ARN is {summary['ARN']!r}, expected {arn!r}"

    refused_name = ctx.unique_name("sim2real-cwv-")

    def create_refused():
        out = w.create_web_acl(Name=refused_name, Scope=SCOPE, DefaultAction={"Allow": {}},
                               Rules=_rules("bad-bot", "CONTAINS_WORD"), VisibilityConfig=_VIS,
                               Tags=tags_)
        ctx.on_cleanup(lambda: _delete_acl(w, refused_name, out["Summary"]["Id"]))
        return out

    expected = (
        "WAFInvalidParameterException",
        "Error reason: Invalid search string 'bad-bot' for CONTAINS_WORD constraint on field "
        "'singleHeader'. Only alphanumeric characters and underscores are allowed., "
        "field: BYTE_MATCH_STATEMENT, parameter: ByteMatchStatement",
    )
    got = _refusal(create_refused)
    assert got == expected, f"CreateWebACL with CONTAINS_WORD 'bad-bot' answered {got!r}, expected {expected!r}"

    names = _acl_names(w)
    assert name in names, "the control web ACL is missing from ListWebACLs"
    assert refused_name not in names, "the refused web ACL appears in ListWebACLs"

    before = w.get_web_acl(Name=name, Scope=SCOPE, Id=summary["Id"])
    token = before["LockToken"]
    assert isinstance(token, str) and token, f"lock token is not a non-empty string: {token!r}"
    got = _refusal(lambda: w.update_web_acl(
        Name=name, Scope=SCOPE, Id=summary["Id"], LockToken=token, DefaultAction={"Allow": {}},
        Rules=_rules("bad-bot", "CONTAINS_WORD"), VisibilityConfig=_VIS))
    assert got == expected, f"UpdateWebACL with CONTAINS_WORD 'bad-bot' answered {got!r}, expected {expected!r}"

    after = w.get_web_acl(Name=name, Scope=SCOPE, Id=summary["Id"])
    stored = after["WebACL"]["Rules"][0]["Statement"]["ByteMatchStatement"]
    assert stored["SearchString"] == b"bad_bot", f"stored search string became {stored['SearchString']!r}"
    assert after["LockToken"] == token, "a refused update changed the web ACL's lock token"

    # The same string is legal once the constraint is CONTAINS, with the same lock token.
    w.update_web_acl(Name=name, Scope=SCOPE, Id=summary["Id"], LockToken=token,
                     DefaultAction={"Allow": {}}, Rules=_rules("bad-bot", "CONTAINS"),
                     VisibilityConfig=_VIS)
    final = w.get_web_acl(Name=name, Scope=SCOPE, Id=summary["Id"])["WebACL"]
    stmt = final["Rules"][0]["Statement"]["ByteMatchStatement"]
    pair = (stmt["SearchString"], stmt["PositionalConstraint"])
    assert pair == (b"bad-bot", "CONTAINS"), f"stored rule after the legal update is {pair!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
