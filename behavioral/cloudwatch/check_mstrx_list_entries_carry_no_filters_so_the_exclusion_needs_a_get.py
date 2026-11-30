"""mstrx-list-entries-carry-no-filters-so-the-exclusion-needs-a-get."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-list-entries-carry-no-filters-so-the-exclusion-needs-a-get"
GROUP = "metric-stream-filters"
SERVICES = ["cloudwatch"]

#: The members a ListMetricStreams entry carries.
_ENTRY_KEYS = {"Arn", "CreationDate", "LastUpdateDate", "Name", "FirehoseArn", "State", "OutputFormat"}


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A ListMetricStreams entry carries exactly seven summary members and no filters, agreeing
    with GetMetricStream on each, so a stream's exclusions are visible only through the Get."""
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    name = _new_stream_name(ctx, "sim2real-mstrx-lst-")
    cw.put_metric_stream(
        Name=name, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json",
        ExcludeFilters=[{"Namespace": "AWS/EC2", "MetricNames": ["CPUUtilization"]}],
        StatisticsConfigurations=[{"IncludeMetrics": [{"Namespace": "AWS/ECS",
                                                       "MetricName": "CPUUtilization"}],
                                   "AdditionalStatistics": ["p99"]}],
    )

    entries = []
    token = None
    while True:
        resp = cw.list_metric_streams(**({"NextToken": token} if token else {}))
        entries += resp.get("Entries") or []
        token = resp.get("NextToken")
        if not token:
            break
    mine = [e for e in entries if e.get("Name") == name]
    assert len(mine) == 1, f"ListMetricStreams must list {name!r} exactly once; found {len(mine)}"
    entry = mine[0]
    assert set(entry) == _ENTRY_KEYS, (
        f"a list entry must carry exactly {sorted(_ENTRY_KEYS)!r}; it carries {sorted(entry)!r}"
    )
    full = cw.get_metric_stream(Name=name)
    assert full.get("ExcludeFilters") == [{"Namespace": "AWS/EC2", "MetricNames": ["CPUUtilization"]}], (
        f"GetMetricStream must hold the exclude filter the list entry omits; got "
        f"{full.get('ExcludeFilters')!r}"
    )
    for key in sorted(_ENTRY_KEYS):
        assert entry[key] == full[key], (
            f"the list entry and GetMetricStream disagree on {key}: {entry[key]!r} vs {full[key]!r}"
        )


def _unbound_arns(ctx) -> tuple[str, str]:
    """A well-formed same-region Firehose ARN and role ARN that resolve to nothing.

    PutMetricStream validates the shape and region of both ARNs but not that they resolve, so a
    configuration check needs no delivery stream behind it.
    """
    return (
        f"arn:aws:firehose:{ctx.region}:{ctx.account}:deliverystream/sim2real-mstrx-unbound",
        f"arn:aws:iam::{ctx.account}:role/sim2real-mstrx-unbound",
    )


def _new_stream_name(ctx, prefix: str) -> str:
    """Return a fresh stream name whose delete is registered before the stream is created."""
    name = ctx.unique_name(prefix)
    ctx.on_cleanup(lambda: _drop_stream(ctx, name))
    return name


def _drop_stream(ctx, name: str) -> None:
    try:
        ctx.client("cloudwatch").delete_metric_stream(Name=name)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"could not delete metric stream {name}: {exc}") from exc


def _error(fn) -> tuple[str, str]:
    """Return the (code, message) of the ClientError fn() raises; a success fails the check."""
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
