"""webacl-delete-releases-ipset-reference."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "webacl-delete-releases-ipset-reference"
GROUP = "webacl-delete"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
GONE = "WAFNonexistentItemException"
GONE_TEXT = "AWS WAF couldn’t perform the operation because your resource doesn’t exist."
IN_USE = "WAFAssociatedItemException"
IN_USE_TEXT = (
    "AWS WAF couldn’t perform the operation because your resource is being used by another "
    "resource or it’s associated with another resource."
)
BUSY = "WAFUnavailableEntityException"
ID_FORM = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _while_code(fn, code, budget_s=90.0):
    """Call ``fn`` until it stops answering ``code``, the documented wait for a referenced entity."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return fn()


def _gone_ok(fn):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != GONE:
            raise


def _drop(getter, deleter, name, rid):
    def undo():
        token = getter(Name=name, Scope=SCOPE, Id=rid)["LockToken"]
        _while_code(lambda: deleter(Name=name, Scope=SCOPE, Id=rid, LockToken=token), IN_USE)
    return lambda: _gone_ok(undo)


def _visibility(metric):
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": metric}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An IP set a web ACL rule references refuses DeleteIPSet with WAFAssociatedItemException;
    once DeleteWebACL makes GetWebACL answer WAFNonexistentItemException, the IP set deletes.
    """
    waf = ctx.client("wafv2")
    base = ctx.unique_name("sim2real-aclref-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    ip_name = f"{base}-ips"
    ips = waf.create_ip_set(Name=ip_name, Scope=SCOPE, IPAddressVersion="IPV4",
                            Addresses=["203.0.113.0/24"], Tags=tag)["Summary"]
    ctx.on_cleanup(_drop(waf.get_ip_set, waf.delete_ip_set, ip_name, ips["Id"]))
    assert ID_FORM.fullmatch(ips["Id"]), f"CreateIPSet returned Id {ips['Id']!r}"
    assert re.fullmatch(
        rf"arn:[^:]+:wafv2:{re.escape(ctx.region)}:{ctx.account}:regional/ipset/"
        rf"{re.escape(ip_name)}/{ips['Id']}", ips["ARN"]), (
        f"CreateIPSet ARN {ips['ARN']!r} does not name the region, account, name and Id"
    )

    acl_name = f"{base}-acl"
    rule = {
        "Name": "block-listed", "Priority": 0, "Action": {"Block": {}},
        "Statement": {"IPSetReferenceStatement": {"ARN": ips["ARN"]}},
        "VisibilityConfig": _visibility("blocklisted"),
    }
    acl = _while_code(lambda: waf.create_web_acl(
        Name=acl_name, Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=[rule],
        VisibilityConfig=_visibility("aclref"), Tags=tag), BUSY)["Summary"]
    ctx.on_cleanup(_drop(waf.get_web_acl, waf.delete_web_acl, acl_name, acl["Id"]))
    assert ID_FORM.fullmatch(acl["Id"]), f"CreateWebACL returned Id {acl['Id']!r}"

    held = waf.get_ip_set(Name=ip_name, Scope=SCOPE, Id=ips["Id"])
    got = _refusal(lambda: waf.delete_ip_set(
        Name=ip_name, Scope=SCOPE, Id=ips["Id"], LockToken=held["LockToken"]))
    assert got == (IN_USE, IN_USE_TEXT), f"DeleteIPSet on a referenced IP set answered {got!r}"
    still = waf.get_ip_set(Name=ip_name, Scope=SCOPE, Id=ips["Id"])["IPSet"]
    assert still["Addresses"] == ["203.0.113.0/24"], f"the refused delete changed {still!r}"

    read = waf.get_web_acl(Name=acl_name, Scope=SCOPE, Id=acl["Id"])
    statement = read["WebACL"]["Rules"][0]["Statement"]
    assert statement == {"IPSetReferenceStatement": {"ARN": ips["ARN"]}}, (
        f"the web ACL rule reads back as {statement!r}"
    )
    waf.delete_web_acl(Name=acl_name, Scope=SCOPE, Id=acl["Id"], LockToken=read["LockToken"])
    got = _refusal(lambda: waf.get_web_acl(Name=acl_name, Scope=SCOPE, Id=acl["Id"]))
    assert got == (GONE, GONE_TEXT), f"GetWebACL after DeleteWebACL answered {got!r}"

    token = waf.get_ip_set(Name=ip_name, Scope=SCOPE, Id=ips["Id"])["LockToken"]
    _while_code(lambda: waf.delete_ip_set(
        Name=ip_name, Scope=SCOPE, Id=ips["Id"], LockToken=token), IN_USE)
    got = _refusal(lambda: waf.get_ip_set(Name=ip_name, Scope=SCOPE, Id=ips["Id"]))
    assert got == (GONE, GONE_TEXT), f"GetIPSet after the released delete answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
