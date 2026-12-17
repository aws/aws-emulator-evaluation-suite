"""challenge-sdk-injection-needs-a-cloudfront-acl-with-targeted-bot-control-else-rejected."""
from __future__ import annotations

import random
import re
import string

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "challenge-sdk-injection-needs-a-cloudfront-acl-with-targeted-bot-control-else-rejected"
GROUP = "web-acl-configuration"
SERVICES = ["wafv2"]

# CLOUDFRONT-scope web ACLs are managed only through the us-east-1 endpoint.
_CLOUDFRONT_REGION = "us-east-1"
_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_BOT_GROUP = "AWSManagedRulesBotControlRuleSet"
_REFUSED = "WAFInvalidOperationException"
# Each refusal is graded by the stable head and tail of its static text, not its guidance prose.
_QUALIFYING_HEAD = "ChallengeJavascriptSdkInjection requires at least one qualifying"
_QUALIFYING_TAIL = "lowering its InspectionLevel."
# REGIONAL scope does not offer the setting at all, whichever resource type key it names.
_SCOPE_HEAD = "Your request contains fields"
_SCOPE_TAIL = "not allowed to use."


def _word(n: int = 10) -> str:
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": metric}


def _bot_rule(level: str) -> dict:
    """Bot Control at the given inspection level, its actions counted only."""
    return {
        "Name": "bot-control", "Priority": 0, "OverrideAction": {"Count": {}},
        "VisibilityConfig": _visibility("botcontrol"),
        "Statement": {"ManagedRuleGroupStatement": {
            "VendorName": "AWS", "Name": _BOT_GROUP,
            "ManagedRuleGroupConfigs": [
                {"AWSManagedRulesBotControlRuleSet": {"InspectionLevel": level}}],
        }},
    }


def _refusal(fn) -> tuple:
    """(code, message) of the refusal fn raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused but succeeded: {result!r}")


def _drop(waf, scope: str, name: str, acl_id: str) -> None:
    try:
        token = waf.get_web_acl(Name=name, Scope=scope, Id=acl_id)["LockToken"]
        waf.delete_web_acl(Name=name, Scope=scope, Id=acl_id, LockToken=token)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
            raise


class _Acl:
    """One web ACL the check owns; every update carries a freshly read lock token."""

    def __init__(self, ctx, waf, scope: str, level: str):
        self.waf, self.scope = waf, scope
        self.name = "sim2realsdk" + _word(10)
        summary = waf.create_web_acl(
            Name=self.name, Scope=scope, DefaultAction={"Allow": {}}, Rules=[_bot_rule(level)],
            VisibilityConfig=_visibility(self.name), Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Summary"]
        self.id = summary["Id"]
        ctx.on_cleanup(lambda: _drop(waf, scope, self.name, summary["Id"]))
        assert _ID.fullmatch(self.id), f"CreateWebACL returned an Id of unexpected form: {self.id!r}"

    def read(self) -> dict:
        return self.waf.get_web_acl(Name=self.name, Scope=self.scope, Id=self.id)["WebACL"]

    def update(self, level: str, injection=None):
        token = self.waf.get_web_acl(Name=self.name, Scope=self.scope, Id=self.id)["LockToken"]
        extra = {}
        if injection is not None:
            extra["AssociationConfig"] = {"ChallengeJavascriptSdkInjection": injection}
        return self.waf.update_web_acl(
            Name=self.name, Scope=self.scope, Id=self.id, LockToken=token,
            DefaultAction={"Allow": {}}, Rules=[_bot_rule(level)],
            VisibilityConfig=_visibility(self.name), **extra)


def _level(acl: dict) -> str:
    configs = acl["Rules"][0]["Statement"]["ManagedRuleGroupStatement"]["ManagedRuleGroupConfigs"]
    return configs[0]["AWSManagedRulesBotControlRuleSet"]["InspectionLevel"]


def _injection(acl: dict):
    return (acl.get("AssociationConfig") or {}).get("ChallengeJavascriptSdkInjection")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ChallengeJavascriptSdkInjection {CLOUDFRONT: {}} is stored and cleared by UpdateWebACL only on
    a CLOUDFRONT web ACL holding Bot Control at TARGETED; COMMON, a lowering that keeps it, and a
    REGIONAL web ACL (CLOUDFRONT or API_GATEWAY key) are refused and leave the ACL unchanged.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-challenge-javascript-sdk-injection.html
    """
    edge = ctx.client("wafv2", region=_CLOUDFRONT_REGION)
    regional = ctx.client("wafv2")
    on = {"CLOUDFRONT": {}}

    cf = _Acl(ctx, edge, "CLOUDFRONT", "COMMON")
    code, message = _refusal(lambda: cf.update("COMMON", on))
    assert (code == _REFUSED and message.startswith(_QUALIFYING_HEAD)
            and message.endswith(_QUALIFYING_TAIL)), (
        f"injection on a CLOUDFRONT ACL with Bot Control COMMON answered {code!r}: {message!r}")
    after = cf.read()
    assert _injection(after) is None and _level(after) == "COMMON", (
        f"a refused update changed the CLOUDFRONT ACL: {after.get('AssociationConfig')!r}, "
        f"level {_level(after)!r}")

    cf.update("TARGETED")
    cf.update("TARGETED", on)
    stored = cf.read()
    assert _injection(stored) == {"CLOUDFRONT": {}}, (
        f"GetWebACL did not read back the injection setting: {stored.get('AssociationConfig')!r}")
    assert _level(stored) == "TARGETED", f"inspection level read back as {_level(stored)!r}"

    code, message = _refusal(lambda: cf.update("COMMON", on))
    assert (code == _REFUSED and message.startswith(_QUALIFYING_HEAD)
            and message.endswith(_QUALIFYING_TAIL)), (
        f"lowering Bot Control to COMMON while keeping injection answered {code!r}: {message!r}")
    kept = cf.read()
    assert _injection(kept) == {"CLOUDFRONT": {}} and _level(kept) == "TARGETED", (
        f"a refused lowering changed the ACL: {kept.get('AssociationConfig')!r}, "
        f"level {_level(kept)!r}")

    cf.update("TARGETED")
    cleared = cf.read()
    assert _injection(cleared) is None, (
        f"an update omitting AssociationConfig left the injection setting in place: "
        f"{cleared.get('AssociationConfig')!r}")

    reg = _Acl(ctx, regional, "REGIONAL", "TARGETED")
    for key in ("CLOUDFRONT", "API_GATEWAY"):
        code, message = _refusal(lambda k=key: reg.update("TARGETED", {k: {}}))
        assert (code == _REFUSED and message.startswith(_SCOPE_HEAD)
                and message.endswith(_SCOPE_TAIL)), (
            f"injection keyed {key} on a REGIONAL ACL answered {code!r}: {message!r}")
        untouched = reg.read()
        assert _injection(untouched) is None, (
            f"a refused {key} update left an injection setting on the REGIONAL ACL: "
            f"{untouched.get('AssociationConfig')!r}")
        assert _level(untouched) == "TARGETED", (
            f"REGIONAL ACL level read back {_level(untouched)!r}")
    reg.update("TARGETED")
    assert _injection(reg.read()) is None, "the REGIONAL ACL control update stored an injection setting"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
