"""describe-metric-filters-prefix-with-asterisk-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-metric-filters-prefix-with-asterisk-rejected"
GROUP = "metric-filters"
SERVICES = ["logs"]


def _refused(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_filter(logs, group: str, name: str) -> None:
    try:
        logs.delete_metric_filter(logGroupName=group, filterName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _listed(logs, group: str, prefix: str) -> set[str]:
    names: set[str] = set()
    pages = logs.get_paginator("describe_metric_filters").paginate(
        logGroupName=group, filterNamePrefix=prefix
    )
    for page in pages:
        names.update(f["filterName"] for f in page["metricFilters"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A filterNamePrefix holding '*' is refused with InvalidParameterException rather than read as
    a wildcard, while a literal prefix selects exactly the filters whose names start with it.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-mfpfx-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_group(logs, group))

    namespace = ctx.unique_name("sim2real-ns-")
    names = {"audit-read", "audit-write", "billing"}
    for name in sorted(names):
        logs.put_metric_filter(
            logGroupName=group,
            filterName=name,
            filterPattern="ERROR",
            metricTransformations=[{
                "metricName": name, "metricNamespace": namespace, "metricValue": "1",
            }],
        )
        ctx.on_cleanup(lambda n=name: _drop_filter(logs, group, n))

    got = _listed(logs, group, "audit")
    assert got == {"audit-read", "audit-write"}, f"prefix 'audit' selected {sorted(got)!r}"
    got = _listed(logs, group, "audit-w")
    assert got == {"audit-write"}, f"prefix 'audit-w' selected {sorted(got)!r}"

    code, message = _refused(
        lambda: logs.describe_metric_filters(logGroupName=group, filterNamePrefix="audit*")
    )
    assert (code, message) == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'filterNamePrefix' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [^:*]*",
    ), f"the prefix 'audit*' was answered {code!r} {message!r}"

    got = _listed(logs, group, "b")
    assert got == {"billing"}, f"prefix 'b' selected {sorted(got)!r} after the refused read"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
