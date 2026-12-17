"""sampling-rule-aws-prefixed-tag-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sampling-rule-aws-prefixed-tag-key-rejected"
GROUP = "sampling-rules"
SERVICES = ["xray"]

_SYSTEM = ("InvalidRequestException", "Caller is an end user and not allowed to mutate system tags")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _drop_rule(xr, name: str):
    def undo() -> None:
        try:
            xr.delete_sampling_rule(RuleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise

    return undo


def _spec(name: str) -> dict:
    return {
        "RuleName": name, "ResourceARN": "*", "Priority": 9417, "FixedRate": 0.1,
        "ReservoirSize": 2, "ServiceName": name, "ServiceType": "*", "Host": "*",
        "HTTPMethod": "POST", "URLPath": "/reserved/*", "Version": 1,
    }


def _tag_map(xr, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in xr.list_tags_for_resource(ResourceARN=arn)["Tags"]}


def _own_rules(xr, wanted: set) -> set:
    pages = xr.get_paginator("get_sampling_rules").paginate()
    return {r["SamplingRule"]["RuleName"] for p in pages for r in p["SamplingRuleRecords"]} & wanted


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Tag keys starting with aws: are reserved on sampling rules: CreateSamplingRule, TagResource
    and UntagResource each refuse one, creating no rule and changing no tag, while plain keys work."""
    xr = ctx.client("xray")
    owned = ctx.unique_name("sim2real-rsv-a-")[:32]
    blocked = ctx.unique_name("sim2real-rsv-b-")[:32]

    rule = xr.create_sampling_rule(
        SamplingRule=_spec(owned), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["SamplingRuleRecord"]["SamplingRule"]
    ctx.on_cleanup(_drop_rule(xr, owned))
    arn = rule["RuleARN"]

    got = _refusal(lambda: xr.create_sampling_rule(
        SamplingRule=_spec(blocked),
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "aws:team", "Value": "core"}],
    ))
    ctx.on_cleanup(_drop_rule(xr, blocked))
    assert got == _SYSTEM, f"CreateSamplingRule with an aws: tag key gave {got!r}"
    listed = _own_rules(xr, {owned, blocked})
    assert listed == {owned}, f"own rules listed after the refused create: {sorted(listed)!r}"

    xr.tag_resource(ResourceARN=arn, Tags=[{"Key": "team", "Value": "core"}])
    before = _tag_map(xr, arn)
    assert before == {"sim2real": CHECK, "team": "core"}, f"tags after a plain TagResource: {before!r}"

    got = _refusal(lambda: xr.tag_resource(ResourceARN=arn, Tags=[{"Key": "aws:team", "Value": "core"}]))
    assert got == _SYSTEM, f"TagResource with an aws: tag key gave {got!r}"
    got = _refusal(lambda: xr.untag_resource(ResourceARN=arn, TagKeys=["aws:team", "team"]))
    assert got == _SYSTEM, f"UntagResource naming an aws: tag key gave {got!r}"
    after = _tag_map(xr, arn)
    assert after == before, f"refused tag calls changed the tags from {before!r} to {after!r}"

    xr.untag_resource(ResourceARN=arn, TagKeys=["team"])
    final = _tag_map(xr, arn)
    assert final == {"sim2real": CHECK}, f"tags after untagging the plain key: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
