"""mstrx-filter-budget-counts-filters-plus-metric-names-and-rejects-past-1000."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-filter-budget-counts-filters-plus-metric-names-and-rejects-past-1000"
GROUP = "metric-stream-filters"
SERVICES = ["cloudwatch"]


#: The exact InvalidParameterValue message for an ExcludeFilters list over the 1,000-entry budget.
_BUDGET_REFUSAL = "ExcludeFilters greater than 1,000"


def _names(n: int) -> list[str]:
    return [f"Metric{i:04d}" for i in range(n)]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """ExcludeFilters' 1,000-entry budget counts filters plus metric names: 1x999 and 2x499 are
    accepted, 1x1000 and 2x500 refused with InvalidParameterValue, keeping the previous filter.
    """
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    name = _new_stream_name(ctx, "sim2real-mstrx-lim-")
    common = dict(Name=name, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json")

    # 1 filter + 999 names = 1000: accepted.
    cw.put_metric_stream(**common, ExcludeFilters=[{"Namespace": "Custom/A", "MetricNames": _names(999)}])
    stored = cw.get_metric_stream(Name=name)["ExcludeFilters"]
    assert len(stored) == 1 and len(stored[0].get("MetricNames") or []) == 999, (
        f"one filter with 999 names must be stored whole; got {len(stored)} filter(s), "
        f"{[len(f.get('MetricNames') or []) for f in stored]!r} names"
    )

    # 1 filter + 1000 names = 1001: refused, previous config kept.
    code, msg = _error(lambda: cw.put_metric_stream(
        **common, ExcludeFilters=[{"Namespace": "Custom/A", "MetricNames": _names(1000)}]))
    assert code == "InvalidParameterValue", (
        f"one filter with 1000 metric names must be InvalidParameterValue; got {code!r}: {msg}"
    )
    assert msg == _BUDGET_REFUSAL, f"1 filter + 1000 names: message {msg!r}, expected {_BUDGET_REFUSAL!r}"
    kept = cw.get_metric_stream(Name=name)["ExcludeFilters"]
    assert len(kept[0].get("MetricNames") or []) == 999, (
        f"the refused put must leave the 999-name filter in place; it holds "
        f"{len(kept[0].get('MetricNames') or [])}"
    )

    # 2 filters + 2*499 names = 1000: accepted.
    cw.put_metric_stream(**common, ExcludeFilters=[
        {"Namespace": "Custom/A", "MetricNames": _names(499)},
        {"Namespace": "Custom/B", "MetricNames": _names(499)},
    ])
    two = cw.get_metric_stream(Name=name)["ExcludeFilters"]
    assert [len(f.get("MetricNames") or []) for f in two] == [499, 499], (
        f"two filters of 499 names must be stored whole; got {[len(f.get('MetricNames') or []) for f in two]!r}"
    )

    # 2 filters + 2*500 names = 1002: refused, even though no single list reaches 1000.
    code, msg = _error(lambda: cw.put_metric_stream(**common, ExcludeFilters=[
        {"Namespace": "Custom/A", "MetricNames": _names(500)},
        {"Namespace": "Custom/B", "MetricNames": _names(500)},
    ]))
    assert code == "InvalidParameterValue", (
        f"two filters of 500 names (1002 entries) must be InvalidParameterValue; got {code!r}: {msg}"
    )
    assert msg == _BUDGET_REFUSAL, f"2 filters x 500 names: message {msg!r}, expected {_BUDGET_REFUSAL!r}"
    still = cw.get_metric_stream(Name=name)["ExcludeFilters"]
    assert [len(f.get("MetricNames") or []) for f in still] == [499, 499], (
        f"the refused put must leave the 2x499 configuration in place; got "
        f"{[len(f.get('MetricNames') or []) for f in still]!r}"
    )


def _unbound_arns(ctx) -> tuple[str, str]:
    """A well-formed same-region Firehose ARN and role ARN that resolve to nothing.

    PutMetricStream validates their shape and region but not that they resolve.
    """
    return (
        f"arn:aws:firehose:{ctx.region}:{ctx.account}:deliverystream/sim2real-mstrx-unbound",
        f"arn:aws:iam::{ctx.account}:role/sim2real-mstrx-unbound",
    )


def _new_stream_name(ctx, prefix: str) -> str:
    """A fresh stream name whose delete is registered before anything is created under it."""
    name = ctx.unique_name(prefix)
    ctx.on_cleanup(lambda: _drop_stream(ctx, name))
    return name


def _drop_stream(ctx, name: str) -> None:
    """Raises on failure so a leak is reported; DeleteMetricStream on an absent name is a no-op."""
    ctx.client("cloudwatch").delete_metric_stream(Name=name)


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message") or ""
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _body(resp: dict) -> dict:
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
