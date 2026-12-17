"""custom-keys-with-lone-ip-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-keys-with-lone-ip-key-rejected"
GROUP = "rate-based"
SERVICES = ["wafv2"]

SCOPE = "REGIONAL"
LONE_IP_MESSAGE = (
    "Error reason: The parameter value isn't supported., field: null, parameter: IP or "
    "ForwardedIP can't be independent keys for CUSTOM_KEYS when type is CUSTOM_KEYS"
)


def _visibility(metric: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": metric}


def _remove(waf, name: str, acl_id: str) -> None:
    """Delete the web ACL with its current token; only its absence counts as already gone."""
    for attempt in range(6):
        try:
            token = waf.get_web_acl(Name=name, Scope=SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in ("WAFOptimisticLockException", "WAFUnavailableEntityException") \
                    or attempt == 5:
                raise
        time.sleep(min(2 ** attempt, 8))


def _create(ctx, waf, name: str, custom_keys: list) -> dict:
    """CreateWebACL with one CUSTOM_KEYS rate rule; whatever it creates is registered for delete."""
    summary = waf.create_web_acl(
        Name=name, Scope=SCOPE, DefaultAction={"Allow": {}},
        Rules=[{
            "Name": "keyed-rate", "Priority": 0, "Action": {"Block": {}},
            "Statement": {"RateBasedStatement": {
                "Limit": 100, "AggregateKeyType": "CUSTOM_KEYS", "CustomKeys": custom_keys,
            }},
            "VisibilityConfig": _visibility("keyedrate"),
        }],
        VisibilityConfig=_visibility(name.replace("-", "")[:120]),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda i=summary["Id"]: _remove(waf, name, i))
    return summary


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _names(waf) -> set[str]:
    names: set[str] = set()
    kwargs = {"Scope": SCOPE, "Limit": 100}
    while True:
        page = waf.list_web_acls(**kwargs)
        names.update(acl["Name"] for acl in page.get("WebACLs", []))
        if not page.get("NextMarker"):
            return names
        kwargs["NextMarker"] = page["NextMarker"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CUSTOM_KEYS rate-based rule whose only key is the IP is refused and creates no web ACL,
    while the same rule with the IP beside a second key is accepted under the same name.
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-behav-wafloneip-")

    refused = _refusal(lambda: _create(ctx, waf, name, [{"IP": {}}]))
    assert refused == ("WAFInvalidParameterException", LONE_IP_MESSAGE), (
        f"a CUSTOM_KEYS rule keyed only on IP answered {refused!r}"
    )
    assert name not in _names(waf), "the refused create left a web ACL under its name"

    accepted = _create(ctx, waf, name, [{"IP": {}}, {"HTTPMethod": {}}])
    statement = waf.get_web_acl(Name=name, Scope=SCOPE, Id=accepted["Id"])["WebACL"]["Rules"][0][
        "Statement"]["RateBasedStatement"]
    assert statement["AggregateKeyType"] == "CUSTOM_KEYS", f"stored {statement!r}"
    assert statement["CustomKeys"] == [{"IP": {}}, {"HTTPMethod": {}}], f"stored {statement!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
