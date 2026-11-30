"""refarch-sftp-metric-filter-reverse-lookup-spans-log-groups-sharing-a-metric."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sftp-metric-filter-reverse-lookup-spans-log-groups-sharing-a-metric"
GROUP = "alarm-validation"
SERVICES = ['logs']


@tags("axis:happy-path", "concern:representation", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """DescribeMetricFilters keyed by (metricName, metricNamespace) looks across every log group
    targeting the metric, not just the filter's own group: a second filter on a different group
    sharing the metric appears beside the first, and deleting one leaves only the other."""
    namespace = _namespace(ctx)
    logs = ctx.client("logs")
    group_a = _make_log_group(ctx)
    group_b = _make_log_group(ctx)

    name_a = _make_filter(ctx, group_a, namespace)
    name_b = _make_filter(ctx, group_b, namespace)
    found = _lookup(logs, namespace)
    assert found == {name_a: group_a, name_b: group_b}, (
        f"with two filters on two DIFFERENT log groups both targeting SftpErrors in {namespace!r}, "
        f"the reverse lookup returned {found!r}; real AWS indexes PutMetricFilter by "
        f"(metricName, metricNamespace) across every log group rather than scoping it to the group "
        f"that owns the filter name, so both must be visible — this is exactly the ambiguity the "
        f"diagnosis relies on NOT existing"
    )

    logs.delete_metric_filter(logGroupName=group_a, filterName=name_a)
    after = _lookup(logs, namespace)
    assert after == {name_b: group_b}, (
        f"after deleting the filter on {group_a!r}, the reverse lookup returned {after!r}, expected "
        f"only the surviving filter {{{name_b!r}: {group_b!r}}} — deleting one group's filter must "
        f"not disturb the sibling filter on the other group nor leave a stale entry behind"
    )


def _lookup(logs, namespace: str) -> dict[str, str]:
    """filterName -> logGroupName for every filter registered against SftpErrors in namespace."""
    return {
        f["filterName"]: f["logGroupName"]
        for page in logs.get_paginator("describe_metric_filters").paginate(
            metricName="SftpErrors", metricNamespace=namespace)
        for f in page.get("metricFilters") or []
    }

def _make_log_group(ctx, **kwargs) -> str:
    """A log group under the /aws/transfer/ path, tokenised so it cannot collide."""
    logs = ctx.client("logs")
    name = "/aws/transfer/" + ctx.unique_name("sim2real-refarch-sftp-")
    logs.create_log_group(logGroupName=name, tags={"Sim2RealOwner": "behavioral-suite"}, **kwargs)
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
