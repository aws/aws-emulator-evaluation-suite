"""create-rule-group-reserved-tag-key-refused."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-rule-group-reserved-tag-key-refused"
GROUP = "tagging"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"
_RESERVED_MESSAGE = (
    "You tried to tag your resources with system tag keys. These tags have an aws: prefix "
    "and are reserved by AWS. Change your tag keys, and try again."
)
_ID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")


def _refusal(fn) -> tuple[int, str, str]:
    """HTTP status, code and message of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return status, err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _visibility(metric: str) -> dict:
    return {
        "SampledRequestsEnabled": False,
        "CloudWatchMetricsEnabled": False,
        "MetricName": metric,
    }


def _ids_by_name(waf) -> dict[str, str]:
    """Every REGIONAL rule group as name -> Id, following NextMarker to the last page."""
    found: dict[str, str] = {}
    kwargs = {"Scope": _SCOPE, "Limit": 100}
    for _ in range(50):
        page = waf.list_rule_groups(**kwargs)
        found.update((rg["Name"], rg["Id"]) for rg in page.get("RuleGroups", []))
        marker = page.get("NextMarker")
        if not marker or not page.get("RuleGroups"):
            return found
        kwargs["NextMarker"] = marker
    raise AssertionError("ListRuleGroups kept returning a NextMarker after 50 pages")


def _delete_named(waf, name: str) -> None:
    """Delete the rule group called ``name`` if one exists; absent is already clean."""
    rg_id = _ids_by_name(waf).get(name)
    if rg_id is None:
        return
    try:
        token = waf.get_rule_group(Name=name, Scope=_SCOPE, Id=rg_id)["LockToken"]
        waf.delete_rule_group(Name=name, Scope=_SCOPE, Id=rg_id, LockToken=token)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateRuleGroup with a tag key under the reserved aws: prefix is refused whole: no rule
    group of that name exists afterwards, and the same request with an ordinary key creates it.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_CreateRuleGroup.html
    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_Tag.html
    Reference: https://docs.aws.amazon.com/tag-editor/latest/userguide/tagging.html
    """
    waf = ctx.client("wafv2")
    name = ctx.unique_name("sim2real-behav-rgtag-")
    base_tags = [{"Key": "sim2real", "Value": CHECK}]
    ctx.on_cleanup(lambda n=name: _delete_named(waf, n))

    status, code, message = _refusal(
        lambda: waf.create_rule_group(
            Name=name,
            Scope=_SCOPE,
            Capacity=10,
            VisibilityConfig=_visibility(name),
            Tags=base_tags + [{"Key": "aws:owner", "Value": "team-a"}],
        )
    )
    assert (status, code, message) == (400, "WAFTagOperationException", _RESERVED_MESSAGE), (
        f"a reserved aws: tag key answered {(status, code, message)!r}"
    )

    listed = _ids_by_name(waf)
    assert name not in listed, (
        f"the refused rule group {name!r} is listed by ListRuleGroups after the refusal"
    )

    created = waf.create_rule_group(
        Name=name,
        Scope=_SCOPE,
        Capacity=10,
        VisibilityConfig=_visibility(name),
        Tags=base_tags + [{"Key": "owner", "Value": "team-a"}],
    )["Summary"]
    rg_id = created["Id"]
    assert _ID_RE.match(rg_id), f"CreateRuleGroup returned an Id of unexpected shape: {rg_id!r}"
    arn = created["ARN"]
    expected_arn = f"arn:aws:wafv2:{ctx.region}:{ctx.account}:regional/rulegroup/{name}/{rg_id}"
    assert arn == expected_arn, f"CreateRuleGroup returned ARN {arn!r}, expected {expected_arn!r}"

    read = waf.get_rule_group(Name=name, Scope=_SCOPE, Id=rg_id)["RuleGroup"]
    assert (read["Name"], read["Id"], read["Capacity"]) == (name, rg_id, 10), (
        f"GetRuleGroup read back {(read['Name'], read['Id'], read['Capacity'])!r}"
    )

    tag_info = waf.list_tags_for_resource(ResourceARN=arn)["TagInfoForResource"]
    stored = {t["Key"]: t["Value"] for t in tag_info.get("TagList", [])}
    assert stored == {"sim2real": CHECK, "owner": "team-a"}, (
        f"ListTagsForResource returned {stored!r} for the accepted rule group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
