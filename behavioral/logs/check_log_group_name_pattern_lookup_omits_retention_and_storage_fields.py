"""log-group-name-pattern-lookup-omits-retention-and-storage-fields."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-group-name-pattern-lookup-omits-retention-and-storage-fields"
GROUP = "log-group-validation"
SERVICES = ["logs"]

_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to fail at; never asserted as a latency
_PATTERN_FIELDS = {"arn", "creationTime", "logGroupArn", "logGroupClass", "logGroupName", "metricFilterCount"}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeLogGroups by logGroupNamePattern omits retention, storage and encryption fields that
    the prefix lookup of the same group carries; both agree on the fields the pattern lookup keeps.
    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeLogGroups.html
    """
    logs = ctx.client("logs")
    base = ctx.unique_name("sim2real-fl-")
    name = f"{base}-Quartz-VpcFlowLogLogGroup1"
    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_group(logs, name))
    logs.put_retention_policy(logGroupName=name, retentionInDays=731)

    by_prefix = [g for g in _groups(logs, logGroupNamePrefix=name) if g["logGroupName"] == name]
    assert len(by_prefix) == 1, f"the prefix lookup returned {by_prefix!r}"
    full = by_prefix[0]
    assert full["retentionInDays"] == 731, f"the prefix lookup reports retention {full.get('retentionInDays')!r}"

    want = f"{base[-6:]}-Quartz-VpcFlowLog"  # matches mid-name, never at the prefix
    # The pattern index can lag creation; poll until the group is listed.
    hits = _poll(lambda: [g for g in _groups(logs, logGroupNamePattern=want) if g["logGroupName"] == name],
                 lambda h: len(h) == 1, description=f"pattern {want!r} lists the group")
    slim = hits[0]
    assert set(slim) == _PATTERN_FIELDS, (
        f"a pattern lookup returned the fields {sorted(slim)!r}; only {sorted(_PATTERN_FIELDS)!r} "
        f"are included when logGroupNamePattern is given"
    )
    assert (slim["arn"], slim["creationTime"]) == (full["arn"], full["creationTime"]), (
        f"the pattern lookup's arn/creationTime {(slim['arn'], slim['creationTime'])!r} disagree with "
        f"the prefix lookup's {(full['arn'], full['creationTime'])!r}"
    )


def _groups(logs, **kw):
    """Every log group DescribeLogGroups returns for `kw`, all pages."""
    out = []
    for page in logs.get_paginator("describe_log_groups").paginate(**kw):
        out.extend(page["logGroups"])
    return out


def _drop_group(logs, name):
    """Delete the group; a group already gone is fine, any other failure raises."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _poll(probe, predicate, *, timeout_s=_POLL_DEADLINE_S, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result); raise naming the last observation on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
