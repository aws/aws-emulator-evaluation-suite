"""data-protection-exclusions-read-false-when-omitted-and-reset-on-update."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-protection-exclusions-read-false-when-omitted-and-reset-on-update"
GROUP = "data-protection"
SERVICES = ["wafv2"]

_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

_FIELD = {"FieldType": "SINGLE_HEADER", "FieldKeys": ["x-account-ref"]}


def _visibility(name: str) -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": name}


def _delete_acl(waf, name: str, acl_id: str) -> None:
    """Delete with a fresh lock token; a lock race is retried a few times."""
    for attempt in range(5):
        try:
            token = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code != "WAFOptimisticLockException" or attempt == 4:
                raise
            time.sleep(2 ** attempt)


def _protections(waf, name: str, acl_id: str) -> tuple[list, str]:
    got = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)
    return got["WebACL"].get("DataProtectionConfig", {}).get("DataProtections", []), got["LockToken"]


def _update(waf, name: str, acl_id: str, token: str, protection: dict) -> None:
    waf.update_web_acl(
        Name=name, Scope="REGIONAL", Id=acl_id, LockToken=token, DefaultAction={"Allow": {}},
        Rules=[], VisibilityConfig=_visibility(name),
        DataProtectionConfig={"DataProtections": [protection]},
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A data protection entry that omits ExcludeRuleMatchDetails and ExcludeRateBasedDetails reads
    back with both false, and an update that omits them again resets a true value to false.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_DataProtection.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-dpx-")
    summary = waf.create_web_acl(
        Name=name, Scope="REGIONAL", DefaultAction={"Allow": {}}, Rules=[],
        VisibilityConfig=_visibility(name),
        DataProtectionConfig={"DataProtections": [{"Field": _FIELD, "Action": "SUBSTITUTION"}]},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id = summary["Id"]
    ctx.on_cleanup(lambda n=name, i=acl_id: _delete_acl(waf, n, i))
    assert re.fullmatch(_UUID, acl_id), "the web ACL Id is not a lowercase UUID"
    assert re.fullmatch(
        rf"arn:[^:]+:wafv2:{ctx.region}:{ctx.account}:regional/webacl/"
        rf"{re.escape(name)}/{re.escape(acl_id)}", summary["ARN"]), (
        "the web ACL ARN is not the regional webacl ARN of its name and Id")

    entries, token = _protections(waf, name, acl_id)
    assert entries == [{"Field": _FIELD, "Action": "SUBSTITUTION",
                        "ExcludeRuleMatchDetails": False, "ExcludeRateBasedDetails": False}], (
        f"an entry created without exclusions reads back as {entries!r}")

    _update(waf, name, acl_id, token, {"Field": _FIELD, "Action": "HASH",
                                       "ExcludeRuleMatchDetails": True})
    entries, token = _protections(waf, name, acl_id)
    assert entries == [{"Field": _FIELD, "Action": "HASH",
                        "ExcludeRuleMatchDetails": True, "ExcludeRateBasedDetails": False}], (
        f"after setting ExcludeRuleMatchDetails the entry reads back as {entries!r}")

    _update(waf, name, acl_id, token, {"Field": _FIELD, "Action": "HASH"})
    entries, _ = _protections(waf, name, acl_id)
    assert entries == [{"Field": _FIELD, "Action": "HASH",
                        "ExcludeRuleMatchDetails": False, "ExcludeRateBasedDetails": False}], (
        f"an update omitting ExcludeRuleMatchDetails left the entry as {entries!r}, "
        "not reset to false")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
