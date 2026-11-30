"""dsw-cli-describe-matches-sdk-derivation."""

from __future__ import annotations

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "dsw-cli-describe-matches-sdk-derivation"
GROUP = "dsw-webacl-derivation"
SERVICES = ["wafv2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The AWS CLI's `list-web-acls` then `get-web-acl` derive the same default action, rule name,
    priority, rate limit, id and ARN as the SDK's own GetWebACL: two independent client stacks
    agreeing over one stored resource, not one envelope's self-consistency.
    """
    require_tools("aws")
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-dsw-")
    summary = _estate_acl(ctx, waf, name)

    listed = _aws(ctx, "wafv2", "list-web-acls", "--scope", _SCOPE, "--limit", "100")
    rows = [a for a in listed.get("WebACLs") or [] if a["Name"] == name]
    assert len(rows) == 1, f"the CLI listed {len(rows)} WebACLs named {name!r}: {rows!r}"
    row = rows[0]
    got = _aws(ctx, "wafv2", "get-web-acl", "--scope", _SCOPE, "--name", row["Name"],
               "--id", row["Id"])["WebACL"]
    rule = got["Rules"][0]
    cli_answer = (next(iter(got["DefaultAction"])).lower(), rule["Name"], rule["Priority"],
                  rule["Statement"]["RateBasedStatement"]["Limit"], got["Id"], got["ARN"])

    sdk, _ = _get(waf, name, summary["Id"])
    srule = sdk["Rules"][0]
    sdk_answer = (next(iter(sdk["DefaultAction"])).lower(), srule["Name"], srule["Priority"],
                  srule["Statement"]["RateBasedStatement"]["Limit"], sdk["Id"], sdk["ARN"])
    assert cli_answer == sdk_answer, f"CLI derived {cli_answer!r}, SDK {sdk_answer!r}"
    assert cli_answer[:4] == ("allow", _ESTATE_RULE_NAME, _ESTATE_RULE_PRIORITY, _ESTATE_RULE_LIMIT), (
        f"the derived answer is {cli_answer[:4]!r}"
    )


def _aws(ctx, *argv: str) -> dict:
    import json
    import subprocess

    proc = subprocess.run(["aws", *argv, "--output", "json", "--region", ctx.region],
                          env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, f"aws {' '.join(argv)} exited {proc.returncode}: {proc.stderr!r}"
    return json.loads(proc.stdout)


_SCOPE = "REGIONAL"

#: A WebACL with a default Allow and one rate-based rule blocking an IP above 2000 requests per
#: window.
_ESTATE_DESCRIPTION = "Web ACL with basic security rules"
_ESTATE_ACL_METRIC = "WebACLMetric"
_ESTATE_RULE_NAME = "RateLimitRule"
_ESTATE_RULE_PRIORITY = 1
_ESTATE_RULE_LIMIT = 2000
_MANAGED_TAG = {"Key": "sim2real:managed", "Value": "true"}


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


def _create_acl(ctx, waf, name: str, rules: list, default=None, **extra) -> dict:
    """The delete is registered before anything else can fail."""
    extra.setdefault("Tags", [_MANAGED_TAG])
    summary = waf.create_web_acl(
        Name=name,
        Scope=_SCOPE,
        DefaultAction=default if default is not None else {"Allow": {}},
        VisibilityConfig=_visibility(_ESTATE_ACL_METRIC),
        Rules=rules,
        **extra,
    )["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(waf, name, summary["Id"]))
    return summary


def _estate_acl(ctx, waf, name: str) -> dict:
    """Creates a WebACL with the default Allow and rate-based rule under our own name."""
    return _create_acl(ctx, waf, name, [_rate_rule()], Description=_ESTATE_DESCRIPTION)


def _get(waf, name: str, acl_id: str) -> tuple[dict, str]:
    resp = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)
    return resp["WebACL"], resp["LockToken"]


def _delete_acl(waf, name: str, acl_id: str) -> None:
    """Fresh LockToken each attempt; a bounded retry on the optimistic lock, never a sleep-and-hope."""
    from botocore.exceptions import ClientError

    for _ in range(5):
        try:
            token = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFOptimisticLockException":
                raise
    raise AssertionError(f"WebACL {name} ({acl_id}) kept losing the lock race; not deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
