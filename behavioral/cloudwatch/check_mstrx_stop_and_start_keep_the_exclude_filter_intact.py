"""mstrx-stop-and-start-keep-the-exclude-filter-intact."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-stop-and-start-keep-the-exclude-filter-intact"
GROUP = "metric-stream-state"
SERVICES = ["cloudwatch"]

_FILTER = [{"Namespace": "AWS/EC2",
            "MetricNames": ["CPUUtilization", "NetworkIn", "NetworkOut", "DiskReadBytes", "DiskWriteBytes"]}]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c4")
def run(ctx) -> None:
    """Stopping and starting a stream changes only its State: the exclude filter survives both,
    and a stopped stream stays visible in ListMetricStreams with State=stopped.
    """
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    name = _new_stream_name(ctx, "sim2real-mstrx-stp-")
    cw.put_metric_stream(Name=name, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json",
                         ExcludeFilters=_FILTER)

    cw.stop_metric_streams(Names=[name])
    stopped = cw.get_metric_stream(Name=name)
    assert stopped.get("State") == "stopped", f"after StopMetricStreams State is {stopped.get('State')!r}"
    assert stopped.get("ExcludeFilters") == _FILTER, (
        f"stopping must not touch the filter; got {stopped.get('ExcludeFilters')!r}"
    )
    listed = []
    token = None
    while True:
        resp = cw.list_metric_streams(**({"NextToken": token} if token else {}))
        listed += [e for e in resp.get("Entries") or [] if e.get("Name") == name]
        token = resp.get("NextToken")
        if not token:
            break
    assert [e.get("State") for e in listed] == ["stopped"], (
        f"a stopped stream must still list once, as stopped; got {listed!r}"
    )

    cw.start_metric_streams(Names=[name])
    started = cw.get_metric_stream(Name=name)
    assert started.get("State") == "running", f"after StartMetricStreams State is {started.get('State')!r}"
    assert started.get("ExcludeFilters") == _FILTER, (
        f"restarting must not touch the filter; got {started.get('ExcludeFilters')!r}"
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
    try:
        ctx.client("cloudwatch").delete_metric_stream(Name=name)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"could not delete metric stream {name}: {exc}") from exc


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
