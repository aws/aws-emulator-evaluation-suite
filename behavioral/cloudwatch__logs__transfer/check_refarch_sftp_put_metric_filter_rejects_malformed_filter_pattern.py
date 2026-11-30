"""refarch-sftp-put-metric-filter-rejects-malformed-filter-pattern."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sftp-put-metric-filter-rejects-malformed-filter-pattern"
GROUP = "alarm-validation"
SERVICES = ['logs']


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A JSON-selector filterPattern (`{$.a = }`) that is not parseable is rejected with the exact
    message for that grammar, distinct from both a valid literal and a malformed bracket pattern.
    """
    group = _make_log_group(ctx)
    namespace = _namespace(ctx)
    logs = ctx.client("logs")
    code, message = _error(lambda: logs.put_metric_filter(
        logGroupName=group, filterName=ctx.unique_name("sim2real-refarch-sftp-mf-"),
        filterPattern="{$.a = }",
        metricTransformations=[{"metricName": "SftpErrors", "metricNamespace": namespace,
                               "metricValue": "1", "defaultValue": 0}]))
    assert (code, message) == ("InvalidParameterException", "Invalid metric filter pattern"), (
        f"a malformed JSON-selector filter pattern raised {(code, message)!r}; real AWS parses the "
        f"pattern and answers a specific InvalidParameterException message — note the code is NOT "
        f"the ResourceNotFoundException an absent log group produces, so the two boundaries are "
        f"distinguishable"
    )
    existing = [f["filterName"] for page in logs.get_paginator("describe_metric_filters").paginate(
        metricName="SftpErrors", metricNamespace=namespace)
        for f in page.get("metricFilters") or []]
    assert existing == [], f"the rejected pattern was registered anyway: {existing!r}"

    # The control: the literal ERROR pattern, everything else identical.
    name = _make_filter(ctx, group, namespace)
    after = {f["filterName"]: f["filterPattern"]
             for page in logs.get_paginator("describe_metric_filters").paginate(
                 metricName="SftpErrors", metricNamespace=namespace)
             for f in page.get("metricFilters") or []}
    assert after == {name: "ERROR"}, (
        f"the control produced {after!r}, expected the single literal ERROR pattern — a bare word "
        f"is a valid pattern and the rejection above must be about parseability"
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

def _error(fn) -> tuple[str, str]:
    """The botocore (code, message) fn() raises.

    RAISES when the call unexpectedly SUCCEEDS rather than returning a falsy sentinel: an emulator
    accepting input real AWS rejects is the strongest signal here, and "" would report it as a mere
    code mismatch.
    """
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, which is the whole claim")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
