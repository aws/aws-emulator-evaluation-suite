"""integration-url-published-while-targeted-bot-control-is-in-the-acl-and-serves-the-challenge-script."""
from __future__ import annotations

import http.client
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "integration-url-published-while-targeted-bot-control-is-in-the-acl-and-serves-the-challenge-script"
GROUP = "application-integration"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_QUIET = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False}
_UUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _bot_control_rule(level: str) -> dict:
    """Bot Control at inspection ``level``, its matches counted only."""
    group = "AWSManagedRulesBotControlRuleSet"
    return {
        "Name": f"bots-{level.lower()}",
        "Priority": 0,
        "OverrideAction": {"Count": {}},
        "VisibilityConfig": {**_QUIET, "MetricName": f"bots{level.lower()}"},
        "Statement": {
            "ManagedRuleGroupStatement": {
                "VendorName": "AWS",
                "Name": group,
                "ManagedRuleGroupConfigs": [{group: {"InspectionLevel": level}}],
            }
        },
    }


def _levels(acl: dict) -> list:
    """The Bot Control inspection level each rule of ``acl`` runs at."""
    return [
        cfg["AWSManagedRulesBotControlRuleSet"]["InspectionLevel"]
        for rule in acl["Rules"]
        for cfg in rule["Statement"].get("ManagedRuleGroupStatement", {}).get("ManagedRuleGroupConfigs", [])
        if "AWSManagedRulesBotControlRuleSet" in cfg
    ]


def _set_rules(waf, name: str, acl_id: str, rules: list) -> None:
    token = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
    waf.update_web_acl(
        Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token, DefaultAction={"Allow": {}},
        VisibilityConfig={**_QUIET, "MetricName": "integrationacl"}, Rules=rules,
    )


def _read_until(read, done, what: str, ctx, cap_s: float = 90.0):
    """Read until ``done(value)`` holds, backing off from 1 s; raise naming the last value."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(cap_s, left - 120.0))
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _fetch(url: str, verify):
    """(status, lower-cased headers, body bytes) of one GET; status None when nothing answered."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(verify)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()
    except (OSError, http.client.HTTPException):
        return None, {}, b""


def _shape(url: str) -> str:
    """``url`` with its minted hex ids masked, so a message names its form and no identifier."""
    return re.sub(r"[0-9a-f]{8,}", "<id>", url)


def _remove_acl(waf, name: str, acl_id: str) -> None:
    token = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
    waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token)


@tags(
    "axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
    "dp:endpoint", "plane:control", "plane:data",
)
def run(ctx) -> None:
    """GetWebACL publishes ApplicationIntegrationURL only while a targeted Bot Control group is in the
    web ACL, not with no rules or with Bot Control at the common level, and that URL serves the
    challenge.js intelligent threat SDK script.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-js-challenge-api.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-intg-acl-")[:128]
    acl_id = waf.create_web_acl(
        Name=name, Scope=_SCOPE, DefaultAction={"Allow": {}},
        VisibilityConfig={**_QUIET, "MetricName": "integrationacl"}, Rules=[],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _remove_acl(waf, name, acl_id), "WAFNonexistentItemException"))
    assert isinstance(acl_id, str) and re.fullmatch(_UUID, acl_id), "CreateWebACL returned an Id that is not a UUID"

    plain = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    assert "ApplicationIntegrationURL" not in plain, (
        f"a web ACL with no rules published an integration URL: {plain.get('ApplicationIntegrationURL')!r}"
    )

    _set_rules(waf, name, acl_id, [_bot_control_rule("COMMON")])
    common = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    assert _levels(common["WebACL"]) == ["COMMON"], (
        f"the web ACL runs Bot Control at levels {_levels(common['WebACL'])!r}, not ['COMMON']"
    )
    assert "ApplicationIntegrationURL" not in common, (
        "a web ACL with Bot Control at the common level published an integration URL of form "
        f"{_shape(str(common.get('ApplicationIntegrationURL')))!r}"
    )

    _set_rules(waf, name, acl_id, [_bot_control_rule("TARGETED")])
    published = _read_until(
        lambda: waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id).get("ApplicationIntegrationURL"),
        lambda url: url is not None,
        "GetWebACL publishing ApplicationIntegrationURL after targeted Bot Control was added", ctx,
    )
    url_form = rf"https://[0-9a-f]+\.{re.escape(ctx.region)}\.sdk\.[a-z0-9.-]+/[0-9a-f]+/[0-9a-f]+/"
    assert re.fullmatch(url_form, published), (
        f"the web ACL published an integration URL of form {_shape(published)!r}, not "
        f"https://<id>.{ctx.region}.sdk.<domain>/<id>/<id>/"
    )
    again = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id).get("ApplicationIntegrationURL")
    assert again == published, f"a second read published {_shape(str(again))!r}, not {_shape(published)!r}"

    script_url = ctx.endpoint_url(published) + "challenge.js"
    status, headers, body = _read_until(
        lambda: _fetch(script_url, ctx.http_verify),
        lambda got: got[0] is not None and got[0] != 404,
        "the integration URL serving challenge.js", ctx,
    )
    assert status == 200, f"GET challenge.js answered {status!r}"
    ctype = headers.get("content-type", "")
    assert "javascript" in ctype, f"challenge.js was served as {ctype!r}"
    text = body.decode("utf-8", "replace")
    assert "AwsWafIntegration" in text, (
        f"challenge.js ({len(body)} bytes) does not define the AwsWafIntegration API"
    )

    _set_rules(waf, name, acl_id, [])
    cleared = _read_until(
        lambda: waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id),
        lambda resp: "ApplicationIntegrationURL" not in resp,
        "GetWebACL dropping ApplicationIntegrationURL once Bot Control was removed", ctx,
    )
    assert cleared["WebACL"]["Rules"] == [], f"the web ACL still holds {len(cleared['WebACL']['Rules'])} rule(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
