"""refarch-sftp-metric-filter-round-trips-literal-pattern-and-default-value."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sftp-metric-filter-round-trips-literal-pattern-and-default-value"
GROUP = "environment-fidelity"
SERVICES = ['logs']


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The metric filter round-trips its literal pattern, its STRING "1" metricValue and its float
    0.0 defaultValue, found by the reverse lookup on metric name and namespace that discovers which
    log group feeds an alarm.
    """
    group = _make_log_group(ctx)
    namespace = _namespace(ctx)
    name = _make_filter(ctx, group, namespace)

    logs = ctx.client("logs")
    found = []
    for page in logs.get_paginator("describe_metric_filters").paginate(
            metricName="SftpErrors", metricNamespace=namespace):
        found.extend(page.get("metricFilters") or [])
    assert len(found) == 1, (
        f"the reverse lookup by metric name and namespace returned {len(found)} filters, expected "
        f"exactly 1: {found!r}. This lookup is how the diagnosis discovers WHICH log group "
        f"feeds the alarm"
    )
    got = found[0]
    assert got["filterName"] == name, (
        f"the filter is named {got['filterName']!r}, not {name!r}"
    )
    assert got["logGroupName"] == group, (
        f"the filter reports log group {got['logGroupName']!r}, not {group!r} — this field is the "
        f"answer to 'which group must receive data for the alarm to fire'"
    )
    assert got["filterPattern"] == "ERROR", (
        f"the stored pattern is {got['filterPattern']!r}; a literal pattern must survive byte for "
        f"byte, unquoted and unwrapped"
    )
    transforms = got["metricTransformations"]
    assert isinstance(transforms, list) and len(transforms) == 1, (
        f"metricTransformations came back as {transforms!r}; a list of one transformation must stay "
        f"a list"
    )
    assert transforms[0]["metricValue"] == "1", (
        f"metricValue came back {transforms[0]['metricValue']!r}; it is the STRING '1' — the field "
        f"is a template in which '$.size' is equally legal, so a number is a different type"
    )
    assert transforms[0]["defaultValue"] == 0.0, (
        f"defaultValue came back {transforms[0].get('defaultValue')!r}, expected 0.0 — its presence "
        f"is why a non-matching line still emits a datapoint"
    )

def _make_log_group(ctx, **kwargs) -> str:
    """A log group under the /aws/transfer/ path, tokenised so it cannot collide."""
    logs = ctx.client("logs")
    name = "/aws/transfer/" + ctx.unique_name("sim2real-refarch-sftp-")
    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK}, **kwargs)
    ctx.on_cleanup(lambda: _drop_log_group(ctx, name))
    return name

def _drop_log_group(ctx, name: str) -> None:
    try:
        ctx.client("logs").delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

def _namespace(ctx) -> str:
    """A tokenised metric namespace.

    SftpErrors is published into the literal namespace `SFTP/Transfer`. The METRIC
    NAME is the part the derivation depends on and is kept verbatim; the namespace is tokenised
    because it is account-and-region scoped shared state, and two runs publishing into one
    namespace would read each other's datapoints as their own.
    """
    return "SFTP/Transfer/" + ctx.unique_name("sim2real-refarch-sftp-")

def _make_filter(ctx, group: str, namespace: str, *, pattern: str = "ERROR") -> str:
    """The metric filter: a LITERAL pattern incrementing SftpErrors by 1, default 0."""
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-refarch-sftp-mf-")
    logs.put_metric_filter(
        logGroupName=group, filterName=name, filterPattern=pattern,
        metricTransformations=[{"metricName": "SftpErrors", "metricNamespace": namespace,
                               "metricValue": "1", "defaultValue": 0}])
    ctx.on_cleanup(lambda: _drop_filter(ctx, group, name))
    return name

def _drop_filter(ctx, group: str, name: str) -> None:
    try:
        ctx.client("logs").delete_metric_filter(logGroupName=group, filterName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
