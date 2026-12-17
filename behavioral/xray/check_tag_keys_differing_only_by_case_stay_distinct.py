"""tag-keys-differing-only-by-case-stay-distinct."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "tag-keys-differing-only-by-case-stay-distinct"
GROUP = "tags"
SERVICES = ["xray"]


def _tag_map(xr, arn: str) -> dict[str, str]:
    found: dict[str, str] = {}
    kwargs = {"ResourceARN": arn}
    while True:
        page = xr.list_tags_for_resource(**kwargs)
        found.update({t["Key"]: t["Value"] for t in page["Tags"]})
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tag keys on a sampling rule are case sensitive: Stage and stage are two tags with their own
    values, and UntagResource of one leaves the other in place.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-tagging.html
    """
    xr = ctx.client("xray")
    name = ctx.unique_name("sim2real-xr-")
    record = xr.create_sampling_rule(
        SamplingRule={
            "RuleName": name,
            "ResourceARN": "*",
            "Priority": 9300,
            "FixedRate": 0.02,
            "ReservoirSize": 0,
            "ServiceName": name,
            "ServiceType": "*",
            "Host": "*",
            "HTTPMethod": "*",
            "URLPath": "*",
            "Version": 1,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: xr.delete_sampling_rule(RuleName=n))
    arn = record["SamplingRuleRecord"]["SamplingRule"]["RuleARN"]
    expected = (
        rf"arn:aws[a-z-]*:xray:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":sampling-rule/{re.escape(name)}"
    )
    assert re.fullmatch(expected, arn), (
        f"RuleARN {arn!r} is not the xray sampling-rule ARN for {name!r} in this Region and account"
    )

    xr.tag_resource(ResourceARN=arn, Tags=[{"Key": "Stage", "Value": "Upper"}])
    xr.tag_resource(ResourceARN=arn, Tags=[{"Key": "stage", "Value": "lower"}])
    both = _tag_map(xr, arn)
    assert both == {"sim2real": CHECK, "Stage": "Upper", "stage": "lower"}, (
        f"after tagging Stage and stage separately the rule holds {both!r}; a case-insensitive "
        f"store merges them into one key"
    )

    xr.tag_resource(ResourceARN=arn, Tags=[{"Key": "STAGE", "Value": "Shout"}])
    xr.untag_resource(ResourceARN=arn, TagKeys=["stage"])
    remaining = _tag_map(xr, arn)
    assert remaining == {"sim2real": CHECK, "Stage": "Upper", "STAGE": "Shout"}, (
        f"untagging 'stage' must remove only that exact key, yet the rule holds {remaining!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
