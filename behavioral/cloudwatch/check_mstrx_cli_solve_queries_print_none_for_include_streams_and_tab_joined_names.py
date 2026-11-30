"""mstrx-cli-solve-queries-print-none-for-include-streams-and-tab-joined-names."""

from __future__ import annotations

import subprocess

from behavioral_harness import tags

CHECK = "mstrx-cli-solve-queries-print-none-for-include-streams-and-tab-joined-names"
GROUP = "metric-stream-derivation"
SERVICES = ["cloudwatch"]

_EXCLUDED = ["CPUUtilization", "NetworkIn", "NetworkOut", "DiskReadBytes", "DiskWriteBytes"]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """`--query ExcludeFilters[0].Namespace` prints `None` for an include-only stream and the
    namespace for an exclude stream; `ExcludeFilters[0].MetricNames` prints names tab-joined in order.
    `None` is the CLI rendering of a JMESPath miss, so it holds only when ExcludeFilters is omitted.
    """
    from fidelity_tests_runner import require_tools

    require_tools("aws")
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    tok = ctx.unique_name("sim2real-mstrx-cli-")
    excl, incl = f"{tok}-exclude", f"{tok}-include"
    for name in (excl, incl):
        ctx.on_cleanup(lambda n=name: _drop_stream(ctx, n))
    common = dict(FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json")
    cw.put_metric_stream(Name=excl, **common,
                         ExcludeFilters=[{"Namespace": "AWS/EC2", "MetricNames": list(_EXCLUDED)}])
    cw.put_metric_stream(Name=incl, **common,
                         IncludeFilters=[{"Namespace": "AWS/EC2"}, {"Namespace": "AWS/Lambda"}])

    def cli(*args: str) -> str:
        proc = subprocess.run(["aws", "cloudwatch", *args, "--region", ctx.region, "--output", "text"],
                              env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
        assert proc.returncode == 0, f"aws cloudwatch {' '.join(args)} exited {proc.returncode}: {proc.stderr}"
        return proc.stdout.rstrip("\n")

    names = cli("list-metric-streams", "--query", "Entries[].Name").split()
    assert excl in names and incl in names, f"list-metric-streams text output misses this run's streams: {names!r}"

    answers = {}
    for name in (excl, incl):
        answers[name] = cli("get-metric-stream", "--name", name, "--query", "ExcludeFilters[0].Namespace")
    assert answers == {excl: "AWS/EC2", incl: "None"}, (
        f"ExcludeFilters[0].Namespace must print AWS/EC2 for the exclude stream and None for the "
        f"include-only one; got {answers!r}"
    )
    printed = cli("get-metric-stream", "--name", excl, "--query", "ExcludeFilters[0].MetricNames")
    assert printed.split("\t") == _EXCLUDED, (
        f"the metric names must print tab-joined in stored order; got {printed!r}"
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
