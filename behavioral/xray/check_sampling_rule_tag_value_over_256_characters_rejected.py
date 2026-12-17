"""sampling-rule-tag-value-over-256-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sampling-rule-tag-value-over-256-characters-rejected"
GROUP = "sampling-rules"
SERVICES = ["xray"]

_LIMIT = 256


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _gone_ok(fn):
    """Run a delete, treating only X-Ray's missing-rule answer as already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise

    return undo


def _rule_body(name: str) -> dict:
    return {
        "RuleName": name, "ResourceARN": "*", "Priority": 9321, "FixedRate": 0.02,
        "ReservoirSize": 0, "ServiceName": name, "ServiceType": "*", "Host": "*",
        "HTTPMethod": "GET", "URLPath": "/tagbound/*", "Version": 1,
    }


def _rule_names(xr) -> set:
    pages = xr.get_paginator("get_sampling_rules").paginate()
    return {r["SamplingRule"]["RuleName"] for p in pages for r in p["SamplingRuleRecords"]}


def _value_error(length: int) -> str:
    return (
        f"1 validation error detected: Value '{'q' * length}' at 'tags.2.member.value' failed to "
        f"satisfy constraint: Member must have length less than or equal to {_LIMIT}"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A sampling-rule tag value of exactly 256 characters is stored and read back intact, while
    257 is refused on CreateSamplingRule and TagResource, leaving no rule and no tag change."""
    xr = ctx.client("xray")
    kept = ctx.unique_name("sim2real-tv-ok-")[:32]
    refused = ctx.unique_name("sim2real-tv-no-")[:32]

    at_limit = "q" * _LIMIT
    created = xr.create_sampling_rule(
        SamplingRule=_rule_body(kept),
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "bound", "Value": at_limit}],
    )
    ctx.on_cleanup(_gone_ok(lambda: xr.delete_sampling_rule(RuleName=kept)))
    arn = created["SamplingRuleRecord"]["SamplingRule"]["RuleARN"]

    stored = {t["Key"]: t["Value"] for t in xr.list_tags_for_resource(ResourceARN=arn)["Tags"]}
    assert stored.get("bound") == at_limit, (
        f"the 256-character tag value read back as {len(stored.get('bound') or '')} characters"
    )

    code, message = _refusal(lambda: xr.create_sampling_rule(
        SamplingRule=_rule_body(refused),
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "bound", "Value": "q" * (_LIMIT + 1)}],
    ))
    ctx.on_cleanup(_gone_ok(lambda: xr.delete_sampling_rule(RuleName=refused)))
    assert (code, message) == ("ValidationException", _value_error(_LIMIT + 1)), (
        f"a 257-character tag value on CreateSamplingRule gave {code!r}: {message!r}"
    )
    names = _rule_names(xr)
    assert kept in names and refused not in names, (
        f"after the refused create, own rules listed: {sorted(n for n in names if n in (kept, refused))!r}"
    )

    code, message = _refusal(lambda: xr.tag_resource(
        ResourceARN=arn,
        Tags=[{"Key": "extra", "Value": "x"}, {"Key": "bound", "Value": "q" * (_LIMIT + 1)}],
    ))
    assert (code, message) == ("ValidationException", _value_error(_LIMIT + 1)), (
        f"a 257-character tag value on TagResource gave {code!r}: {message!r}"
    )
    after = {t["Key"]: t["Value"] for t in xr.list_tags_for_resource(ResourceARN=arn)["Tags"]}
    assert after == stored, (
        f"a refused TagResource changed the rule's tag keys from {sorted(stored)!r} to {sorted(after)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
