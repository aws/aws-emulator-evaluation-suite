"""dsw-update-omitting-captcha-config-and-token-domains-clears-them."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "dsw-update-omitting-captcha-config-and-token-domains-clears-them"
GROUP = "dsw-webacl-update"
SERVICES = ["wafv2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateWebACL is a full replacement for its optional blocks too: an update that omits a
    previously-set CaptchaConfig or TokenDomains clears each of them, the same
    replace-versus-merge semantics an emulator that merges the update into the stored body would miss.
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-dsw-")
    summary = _create_acl(
        ctx, waf, name, [_rate_rule()],
        CaptchaConfig={"ImmunityTimeProperty": {"ImmunityTime": 120}},
        TokenDomains=["sim2real-example.com"],
    )
    before, token = _get(waf, name, summary["Id"])
    assert before.get("CaptchaConfig") == {"ImmunityTimeProperty": {"ImmunityTime": 120}}, (
        f"setup did not store CaptchaConfig: {before.get('CaptchaConfig')!r}"
    )
    assert before.get("TokenDomains") == ["sim2real-example.com"], (
        f"setup did not store TokenDomains: {before.get('TokenDomains')!r}"
    )
    waf.update_web_acl(
        Name=name, Scope=_SCOPE, Id=summary["Id"], LockToken=token, DefaultAction={"Allow": {}},
        VisibilityConfig=_visibility(_ESTATE_ACL_METRIC), Rules=[_rate_rule()],
    )
    after, _ = _get(waf, name, summary["Id"])
    assert "CaptchaConfig" not in after, (
        f"an update omitting CaptchaConfig must clear it, it reads {after.get('CaptchaConfig')!r}"
    )
    assert "TokenDomains" not in after, (
        f"an update omitting TokenDomains must clear it, it reads {after.get('TokenDomains')!r}"
    )


_SCOPE = "REGIONAL"
_MANAGED_TAG = {"Key": "sim2real:managed", "Value": "true"}

_ESTATE_ACL_METRIC = "WebACLMetric"
_ESTATE_RULE_NAME = "RateLimitRule"
_ESTATE_RULE_PRIORITY = 1
_ESTATE_RULE_LIMIT = 2000


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": metric}


def _rate_rule(name: str = _ESTATE_RULE_NAME, priority: int = _ESTATE_RULE_PRIORITY,
               limit: int = _ESTATE_RULE_LIMIT, **statement_extra) -> dict:
    statement = {"Limit": limit, "AggregateKeyType": "IP"}
    statement.update(statement_extra)
    return {
        "Name": name,
        "Priority": priority,
        "Statement": {"RateBasedStatement": statement},
        "Action": {"Block": {}},
        "VisibilityConfig": _visibility(name),
    }


def _create_acl(ctx, waf, name: str, rules: list, **extra) -> dict:
    """CreateWebACL in REGIONAL scope, tagged for cleanup; the delete is registered before
    anything else can fail."""
    extra.setdefault("Tags", [_MANAGED_TAG])
    summary = waf.create_web_acl(
        Name=name,
        Scope=_SCOPE,
        DefaultAction={"Allow": {}},
        VisibilityConfig=_visibility(_ESTATE_ACL_METRIC),
        Rules=rules,
        **extra,
    )["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(waf, name, summary["Id"]))
    return summary


def _get(waf, name: str, acl_id: str) -> tuple[dict, str]:
    resp = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    return resp["WebACL"], resp["LockToken"]


def _delete_acl(waf, name: str, acl_id: str) -> None:
    """Fresh LockToken each attempt; a bounded retry on the optimistic lock, never a sleep-and-hope."""
    from botocore.exceptions import ClientError

    for attempt in range(5):
        try:
            token = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFOptimisticLockException" or attempt == 4:
                raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
