"""create-sampling-rule-tag-key-over-128-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-sampling-rule-tag-key-over-128-rejected"
GROUP = "tags"
SERVICES = ["xray"]

_KEY_LIMIT = 128


def _rule(name: str) -> dict:
    return {
        "RuleName": name,
        "ResourceARN": "*",
        "Priority": 9100,
        "FixedRate": 0.05,
        "ReservoirSize": 1,
        "ServiceName": name,
        "ServiceType": "*",
        "Host": "*",
        "HTTPMethod": "*",
        "URLPath": "*",
        "Version": 1,
    }


def _rule_names(xr) -> set[str]:
    return {
        rec["SamplingRule"]["RuleName"]
        for page in xr.get_paginator("get_sampling_rules").paginate()
        for rec in page["SamplingRuleRecords"]
    }


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateSamplingRule stores a tag key of exactly 128 characters and refuses one of 129,
    creating no rule for the refused request.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-tagging.html
    """
    xr = ctx.client("xray")
    kept = ctx.unique_name("sim2real-xr-")
    refused = ctx.unique_name("sim2real-xr-")
    key_at_limit = "k" * _KEY_LIMIT
    key_over_limit = "k" * (_KEY_LIMIT + 1)

    record = xr.create_sampling_rule(
        SamplingRule=_rule(kept),
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": key_at_limit, "Value": "at-limit"}],
    )
    ctx.on_cleanup(lambda n=kept: xr.delete_sampling_rule(RuleName=n))
    rule_arn = record["SamplingRuleRecord"]["SamplingRule"]["RuleARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:xray:{re.escape(ctx.region)}:{ctx.account}:sampling-rule/{re.escape(kept)}",
        rule_arn,
    ), f"RuleARN {rule_arn!r} does not name sampling rule {kept!r} in this account and region"

    stored = {}
    kwargs = {"ResourceARN": rule_arn}
    while True:
        page = xr.list_tags_for_resource(**kwargs)
        stored.update({t["Key"]: t["Value"] for t in page["Tags"]})
        if not page.get("NextToken"):
            break
        kwargs["NextToken"] = page["NextToken"]
    assert stored == {"sim2real": CHECK, key_at_limit: "at-limit"}, (
        f"the rule created with a {_KEY_LIMIT}-character tag key holds tags "
        f"{ {k[:12] + '...' if len(k) > 12 else k: v for k, v in stored.items()}!r} "
        f"(key lengths {sorted(len(k) for k in stored)!r})"
    )

    try:
        result = xr.create_sampling_rule(
            SamplingRule=_rule(refused),
            Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": key_over_limit, "Value": "over"}],
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda n=refused: xr.delete_sampling_rule(RuleName=n))
        raise AssertionError(
            f"a {_KEY_LIMIT + 1}-character tag key was accepted, creating {result!r}"
        )
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{key_over_limit}' at 'tags.2.member.key' failed "
        f"to satisfy constraint: Member must have length less than or equal to {_KEY_LIMIT}",
    ), f"a {_KEY_LIMIT + 1}-character tag key was refused with {got!r}"

    names = _rule_names(xr)
    assert kept in names, f"the accepted rule {kept!r} is missing from GetSamplingRules"
    assert refused not in names, (
        f"the refused CreateSamplingRule left a rule named {refused!r} in GetSamplingRules"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
