"""create-sampling-rule-fifty-one-tags-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-sampling-rule-fifty-one-tags-rejected"
GROUP = "tag-limits"
SERVICES = ["xray"]

_TAG_LIMIT = 50


def _rule(name: str) -> dict:
    return {
        "RuleName": name,
        "ResourceARN": "*",
        "Priority": 9000,
        "FixedRate": 0.05,
        "ReservoirSize": 1,
        "ServiceName": name,
        "ServiceType": "*",
        "Host": "*",
        "HTTPMethod": "*",
        "URLPath": "*",
        "Version": 1,
    }


def _tag_set(count: int) -> list[dict]:
    return [{"Key": f"label-{i:02d}", "Value": f"v{i:02d}"} for i in range(count)]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_rule(xray, name: str) -> None:
    try:
        xray.delete_sampling_rule(RuleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidRequestException":
            raise


def _own_rule_names(xray, names: set[str]) -> set[str]:
    found = set()
    for page in xray.get_paginator("get_sampling_rules").paginate():
        for rec in page["SamplingRuleRecords"]:
            rule_name = rec["SamplingRule"].get("RuleName")
            if rule_name in names:
                found.add(rule_name)
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateSamplingRule accepts exactly 50 tags and stores all of them, and refuses 51 with its
    exact error, leaving no rule behind under the refused name.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-tagging.html
    """
    xray = ctx.client("xray")
    at_limit = ctx.unique_name("sim2real-sr50-")
    over_limit = ctx.unique_name("sim2real-sr51-")

    ctx.on_cleanup(lambda n=over_limit: _delete_rule(xray, n))
    code, message = _refusal(
        lambda: xray.create_sampling_rule(
            SamplingRule=_rule(over_limit), Tags=_tag_set(_TAG_LIMIT + 1)
        )
    )
    assert (code, message) == (
        "InvalidRequestException", "The resultant tag set must not have more than 50 user tags."
    ), (
        f"51 tags on a new sampling rule gave {(code, message)!r}"
    )

    created = xray.create_sampling_rule(SamplingRule=_rule(at_limit), Tags=_tag_set(_TAG_LIMIT))
    ctx.on_cleanup(lambda n=at_limit: _delete_rule(xray, n))
    rule_arn = created["SamplingRuleRecord"]["SamplingRule"]["RuleARN"]

    stored = {}
    for page in xray.get_paginator("list_tags_for_resource").paginate(ResourceARN=rule_arn):
        stored.update({t["Key"]: t["Value"] for t in page["Tags"]})
    expected = {t["Key"]: t["Value"] for t in _tag_set(_TAG_LIMIT)}
    assert stored == expected, (
        f"the rule created with 50 tags lists {len(stored)} tags; missing "
        f"{sorted(set(expected) - set(stored))!r}, extra {sorted(set(stored) - set(expected))!r}"
    )

    present = _own_rule_names(xray, {at_limit, over_limit})
    assert present == {at_limit}, (
        f"GetSamplingRules shows {sorted(present)!r} of the two names; only the rule created with "
        f"50 tags should exist"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
