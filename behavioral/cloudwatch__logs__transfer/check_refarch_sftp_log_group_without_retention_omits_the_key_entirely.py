"""refarch-sftp-log-group-without-retention-omits-the-key-entirely."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sftp-log-group-without-retention-omits-the-key-entirely"
GROUP = "environment-fidelity"
SERVICES = ['logs']

_PREFIX = "/aws/transfer/sim2real-refarch-sftp-"


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A declared retention round-trips to its value; an unset one omits retentionInDays
    entirely, never 0, the value PutRetentionPolicy refuses to accept back. Two such groups
    sharing a name prefix keep that distinction independently within one DescribeLogGroups page.
    """
    logs = ctx.client("logs")
    retained = _make_log_group(ctx)
    logs.put_retention_policy(logGroupName=retained, retentionInDays=30)
    default = _make_log_group(ctx)

    def describe(name: str) -> dict:
        found = [g for page in logs.get_paginator("describe_log_groups").paginate(
            logGroupNamePrefix=name) for g in page.get("logGroups") or []
            if g["logGroupName"] == name]
        assert len(found) == 1, f"DescribeLogGroups returned {len(found)} groups named {name!r}"
        return found[0]

    with_policy = describe(retained)
    assert with_policy["retentionInDays"] == 30, (
        f"the declared retention came back {with_policy.get('retentionInDays')!r}, not 30"
    )
    without = describe(default)
    assert "retentionInDays" not in without, (
        f"a group with no retention policy reports "
        f"retentionInDays={without.get('retentionInDays')!r}; real AWS omits the key, and 0 is not "
        f"a value PutRetentionPolicy will even accept back"
    )
    assert without["logGroupClass"] == "STANDARD", (
        f"logGroupClass came back {without['logGroupClass']!r}; STANDARD is the documented default "
        f"and must be reported rather than omitted"
    )
    assert without["storedBytes"] == 0, (
        f"a group with no events reports storedBytes={without['storedBytes']!r}, expected 0"
    )
    assert without["arn"].endswith(f"log-group:{default}:*"), (
        f"the group ARN is {without['arn']!r}; it must end with log-group:{default}:*, which is "
        f"what a metric filter's and a structuredLogDestination's ARN must match"
    )

    # Both groups share one name prefix: a single DescribeLogGroups page must keep each entry's
    # own retentionInDays distinct rather than cloning or dropping it across sibling entries.
    paged = {
        g["logGroupName"]: g
        for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=_PREFIX)
        for g in page.get("logGroups") or []
        if g["logGroupName"] in (retained, default)
    }
    assert set(paged) == {retained, default}, (
        f"a shared-prefix DescribeLogGroups page must return both groups, got {sorted(paged)}"
    )
    assert paged[retained]["retentionInDays"] == 30, (
        f"the retained group's entry in the shared-prefix page lost its retention: "
        f"{paged[retained].get('retentionInDays')!r}"
    )
    assert "retentionInDays" not in paged[default], (
        f"the default group's entry in the shared-prefix page gained a retention value from its "
        f"sibling: {paged[default].get('retentionInDays')!r}"
    )

def _make_log_group(ctx, **kwargs) -> str:
    """A log group under the /aws/transfer/ path, tokenised so it cannot collide."""
    logs = ctx.client("logs")
    name = "/aws/transfer/" + ctx.unique_name("sim2real-refarch-sftp-")
    logs.create_log_group(logGroupName=name, tags={"Sim2RealOwner": "behavioral-suite"}, **kwargs)
    ctx.on_cleanup(lambda: _drop_log_group(logs, name))
    return name

def _drop_log_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
