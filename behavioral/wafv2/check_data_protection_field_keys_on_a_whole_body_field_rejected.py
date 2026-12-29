"""data-protection-field-keys-on-a-whole-body-field-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-protection-field-keys-on-a-whole-body-field-rejected"
GROUP = "data-protection"
SERVICES = ["wafv2"]

_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) fn raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused, but it returned {result!r}")


def _update(waf, name: str, acl_id: str, token: str, field: dict):
    return waf.update_web_acl(
        Name=name, Scope="REGIONAL", Id=acl_id, LockToken=token, DefaultAction={"Allow": {}},
        Rules=[], VisibilityConfig=_visibility(name),
        DataProtectionConfig={"DataProtections": [{"Field": field, "Action": "SUBSTITUTION"}]},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A BODY data protection field protects the whole body and takes no FieldKeys: naming keys is
    refused and leaves the web ACL unchanged, while the same field without keys is accepted.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_FieldToProtect.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-dpk-")
    summary = waf.create_web_acl(
        Name=name, Scope="REGIONAL", DefaultAction={"Allow": {}}, Rules=[],
        VisibilityConfig=_visibility(name), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id = summary["Id"]
    ctx.on_cleanup(lambda n=name, i=acl_id: _delete_acl(waf, n, i))
    assert re.fullmatch(_UUID, acl_id), "the web ACL Id is not a lowercase UUID"
    assert re.fullmatch(
        rf"arn:[^:]+:wafv2:{ctx.region}:{ctx.account}:regional/webacl/"
        rf"{re.escape(name)}/{re.escape(acl_id)}", summary["ARN"]), (
        "the web ACL ARN is not the regional webacl ARN of its name and Id")

    token = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
    key = "password"
    got = _refusal(lambda: _update(waf, name, acl_id, token,
                                   {"FieldType": "BODY", "FieldKeys": [key]}))
    want = ("WAFInvalidParameterException",
            "Error reason: Your request in not valid., field: null, "
            f"parameter: FieldToProtect(fieldType=BODY, fieldKeys=[{key}])")
    assert got == want, f"BODY with FieldKeys answered {got!r}, expected {want!r}"

    after = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)
    assert "DataProtectionConfig" not in after["WebACL"], (
        f"the refused update still left {after['WebACL'].get('DataProtectionConfig')!r}")
    assert after["LockToken"] == token, "the refused update rotated the lock token"

    _update(waf, name, acl_id, token, {"FieldType": "BODY"})
    stored = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["WebACL"]
    entries = stored.get("DataProtectionConfig", {}).get("DataProtections", [])
    assert [(e["Field"], e["Action"]) for e in entries] == [({"FieldType": "BODY"}, "SUBSTITUTION")], (
        f"the keyless BODY entry reads back as {entries!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
