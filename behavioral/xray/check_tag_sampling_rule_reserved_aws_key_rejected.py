"""tag-sampling-rule-reserved-aws-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-sampling-rule-reserved-aws-key-rejected"
GROUP = "tagging"
SERVICES = ["xray"]


def _tags_of(xr, arn: str) -> dict:
    found = {}
    for page in xr.get_paginator("list_tags_for_resource").paginate(ResourceARN=arn):
        for t in page["Tags"]:
            found[t["Key"]] = t["Value"]
    return found


def _refusal(fn) -> tuple:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource on a live sampling rule refuses a batch holding an aws: key and applies none of
    it, so the batch's legal key is absent until it is sent on its own.

    Reference: https://docs.aws.amazon.com/xray/latest/api/API_TagResource.html
    """
    xr = ctx.client("xray")
    name = ctx.unique_name("sim2real-xt-")
    rule = xr.create_sampling_rule(
        SamplingRule={
            "RuleName": name, "ResourceARN": "*", "Priority": 8300, "FixedRate": 0.1,
            "ReservoirSize": 1, "ServiceName": "*", "ServiceType": "*", "Host": "*",
            "HTTPMethod": "*", "URLPath": "*", "Version": 1,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["SamplingRuleRecord"]["SamplingRule"]
    ctx.on_cleanup(lambda: xr.delete_sampling_rule(RuleName=name))
    arn = rule["RuleARN"]

    refused = _refusal(lambda: xr.tag_resource(ResourceARN=arn, Tags=[
        {"Key": "cost-center", "Value": "4410"},
        {"Key": "aws:cost-center", "Value": "4410"},
    ]))
    assert refused == (
        "InvalidRequestException", "Caller is an end user and not allowed to mutate system tags"
    ), f"a batch with an aws: key must be refused with its reason, got {refused!r}"

    held = _tags_of(xr, arn)
    assert held == {"sim2real": CHECK}, (
        f"the refused batch must apply none of its tags, the rule carries {held!r}"
    )

    xr.tag_resource(ResourceARN=arn, Tags=[{"Key": "cost-center", "Value": "4410"}])
    held = _tags_of(xr, arn)
    assert held == {"sim2real": CHECK, "cost-center": "4410"}, (
        f"the legal key sent alone must be applied, the rule carries {held!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
