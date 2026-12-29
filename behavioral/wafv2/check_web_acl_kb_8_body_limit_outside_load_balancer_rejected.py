"""web-acl-kb-8-body-limit-outside-load-balancer-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "web-acl-kb-8-body-limit-outside-load-balancer-rejected"
GROUP = "association-config"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
_NOT_FOUND = "WAFNonexistentItemException"
_OTHER_REGIONAL_TYPES = ("API_GATEWAY", "COGNITO_USER_POOL", "APP_RUNNER_SERVICE",
                         "VERIFIED_ACCESS_INSTANCE")


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": metric}


def _unsupported(kind: str) -> str:
    return ("Error reason: The parameter value isn't supported., field: ASSOCIATED_RESOURCE_TYPE,"
            f" parameter: {kind}")


def _body_limits(**limits: str) -> dict:
    return {"RequestBody": {k: {"DefaultSizeInspectionLimit": v} for k, v in limits.items()}}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown_acl(waf, name: str, acl_id: str):
    def undo() -> None:
        try:
            token = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _NOT_FOUND:
                raise
    return undo


def _names_listed(waf, ctx, prefix: str) -> set[str]:
    names: set[str] = set()
    marker = None
    while (ctx.time_left() or 900.0) > 30:
        kw = {"Scope": SCOPE, "Limit": 100}
        if marker:
            kw["NextMarker"] = marker
        page = waf.list_web_acls(**kw)
        names |= {a["Name"] for a in page.get("WebACLs", []) if a["Name"].startswith(prefix)}
        marker = page.get("NextMarker")
        if not marker or not page.get("WebACLs"):
            return names
    raise AssertionError("ListWebACLs did not finish paging within the check's budget")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A KB_8 body inspection limit is accepted only for APPLICATION_LOAD_BALANCER: CreateWebACL and
    UpdateWebACL refuse it for every other regional resource type and store nothing.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_RequestBodyAssociatedResourceTypeConfig.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-kb8-")
    common = dict(Scope=SCOPE, DefaultAction={"Allow": {}}, Rules=[],
                  VisibilityConfig=_visibility(name.replace("-", "")[-60:]),
                  Tags=[{"Key": "sim2real", "Value": CHECK}])

    for kind in _OTHER_REGIONAL_TYPES:
        code, message = _refusal(lambda k=kind: waf.create_web_acl(
            Name=name, AssociationConfig=_body_limits(**{k: "KB_8"}), **common))
        assert (code, message) == ("WAFInvalidParameterException", _unsupported(kind)), (
            f"CreateWebACL with {kind} KB_8 answered {code!r}: {message!r}")
        assert name not in _names_listed(waf, ctx, name), (
            f"the refused CreateWebACL with {kind} KB_8 left a web ACL")

    created = waf.create_web_acl(
        Name=name, AssociationConfig=_body_limits(APPLICATION_LOAD_BALANCER="KB_8"), **common)
    acl_id = created["Summary"]["Id"]
    ctx.on_cleanup(_teardown_acl(waf, name, acl_id))
    assert re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", acl_id), (
        f"CreateWebACL returned an Id of unexpected form: {acl_id!r}")
    deadline = time.monotonic() + min(60.0, max((ctx.time_left() or 900.0) - 60.0, 5.0))
    while name not in _names_listed(waf, ctx, name):
        assert time.monotonic() < deadline, "the accepted ALB KB_8 web ACL never listed"
        time.sleep(2)
    alb_only = _body_limits(APPLICATION_LOAD_BALANCER="KB_8")
    stored = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)
    assert stored["WebACL"].get("AssociationConfig") == alb_only, (
        f"the ALB KB_8 limit read back as {stored['WebACL'].get('AssociationConfig')!r}")

    upd = {k: v for k, v in common.items() if k != "Tags"}
    for kind in _OTHER_REGIONAL_TYPES:
        token = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
        limits = _body_limits(APPLICATION_LOAD_BALANCER="KB_8", **{kind: "KB_8"})
        code, message = _refusal(lambda t=token, lim=limits: waf.update_web_acl(
            Name=name, Id=acl_id, LockToken=t, AssociationConfig=lim, **upd))
        assert (code, message) == ("WAFInvalidParameterException", _unsupported(kind)), (
            f"UpdateWebACL with {kind} KB_8 answered {code!r}: {message!r}")
        kept = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["WebACL"].get("AssociationConfig")
        assert kept == alb_only, f"after the refused {kind} update the config read {kept!r}"

    token = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
    neighbour = _body_limits(APPLICATION_LOAD_BALANCER="KB_8", API_GATEWAY="KB_16")
    waf.update_web_acl(Name=name, Id=acl_id, LockToken=token, AssociationConfig=neighbour, **upd)
    final = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["WebACL"].get("AssociationConfig")
    assert final == neighbour, f"the API_GATEWAY KB_16 neighbour read back as {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
