"""put-retention-policy-on-a-missing-group-not-found-and-creates-nothing."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-retention-policy-on-a-missing-group-not-found-and-creates-nothing"
GROUP = "log-group-configuration"
SERVICES = ["logs"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutRetentionPolicy on a log group that does not exist is refused ResourceNotFoundException and
    does not create the group; once the group is created the identical call sets 731 days.
    """
    logs = ctx.client("logs")
    base = ctx.unique_name("sim2real-fl-")
    control = f"{base}-VpcFlowLogLogGroup1"
    _create(ctx, logs, control)
    logs.put_retention_policy(logGroupName=control, retentionInDays=731)
    assert _retention(logs, control) == 731, "control: a two-year retention must read back as 731"

    orphan = f"{base}-VpcFlowLogLogGroup2"
    got = _error(lambda: logs.put_retention_policy(logGroupName=orphan, retentionInDays=731))
    expected = ("ResourceNotFoundException", "The specified log group does not exist.")
    assert got == expected, f"PutRetentionPolicy on a missing group returned {got!r}, expected {expected!r}"
    listed = [g["logGroupName"] for g in _groups(logs, orphan)]
    assert listed == [], f"the refused PutRetentionPolicy left log groups {listed!r} behind"

    _create(ctx, logs, orphan)
    assert "retentionInDays" not in _one(logs, orphan), "a freshly created group must carry no retention"
    logs.put_retention_policy(logGroupName=orphan, retentionInDays=731)
    assert _retention(logs, orphan) == 731, (
        f"after creating the group the same call must set 731, got {_retention(logs, orphan)!r}"
    )


def _create(ctx, logs, name):
    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_group(logs, name))


def _groups(logs, prefix):
    out = []
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix):
        out.extend(page["logGroups"])
    return out


def _one(logs, name):
    got = [g for g in _groups(logs, name) if g["logGroupName"] == name]
    assert len(got) == 1, f"DescribeLogGroups prefix={name!r} returned {got!r}"
    return got[0]


def _retention(logs, name):
    return _one(logs, name).get("retentionInDays")


def _error(fn):
    """(code, message) of the ClientError fn() raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, it succeeded: {result!r}")


def _drop_group(logs, name):
    """Delete the group; a group already gone is fine, any other failure raises."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
