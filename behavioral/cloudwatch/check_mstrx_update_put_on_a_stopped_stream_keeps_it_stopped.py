"""mstrx-update-put-on-a-stopped-stream-keeps-it-stopped."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mstrx-update-put-on-a-stopped-stream-keeps-it-stopped"
GROUP = "environment-fidelity"
SERVICES = ["cloudwatch"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutMetricStream on an existing stream changes its configuration but not its state: a stopped
    stream stays stopped after the update, so editing filters never silently resumes delivery.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricStream.html
    """
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    name = ctx.unique_name("sim2real-mstrx-upd-")
    ctx.on_cleanup(_teardown(lambda: cw.delete_metric_stream(Name=name), "ResourceNotFoundException"))
    cw.put_metric_stream(Name=name, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json",
                         ExcludeFilters=[{"Namespace": "AWS/EC2"}],
                         Tags=[{"Key": "sim2real", "Value": CHECK}])
    created = cw.get_metric_stream(Name=name)
    assert created["State"] == "running", f"a new stream starts running, got {created['State']!r}"

    cw.stop_metric_streams(Names=[name])
    _poll(lambda: cw.get_metric_stream(Name=name)["State"], lambda s: s == "stopped",
          description="the stream reaching stopped")

    cw.put_metric_stream(Name=name, FirehoseArn=firehose_arn, RoleArn=role_arn,
                         OutputFormat="opentelemetry1.0",
                         ExcludeFilters=[{"Namespace": "AWS/EC2"}, {"Namespace": "AWS/Lambda"}])
    updated = cw.get_metric_stream(Name=name)
    assert (updated["OutputFormat"], [f["Namespace"] for f in updated["ExcludeFilters"]]) == (
        "opentelemetry1.0", ["AWS/EC2", "AWS/Lambda"]
    ), (
        f"the update should store the new config, got OutputFormat={updated.get('OutputFormat')!r} "
        f"ExcludeFilters={updated.get('ExcludeFilters')!r}"
    )
    assert updated["State"] == "stopped", (
        f"updating a stopped stream must leave it stopped, got State={updated['State']!r}"
    )
    listed = [s for s in _list_streams(cw) if s["Name"] == name]
    assert [s["State"] for s in listed] == ["stopped"], (
        f"ListMetricStreams should show the updated stream once as stopped, got {listed!r}"
    )

    # Control: the same update on a running stream leaves it running.
    cw.start_metric_streams(Names=[name])
    _poll(lambda: cw.get_metric_stream(Name=name)["State"], lambda s: s == "running",
          description="the stream reaching running")
    cw.put_metric_stream(Name=name, FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json",
                         ExcludeFilters=[{"Namespace": "AWS/EC2"}])
    again = cw.get_metric_stream(Name=name)
    assert (again["State"], again["OutputFormat"]) == ("running", "json"), (
        f"updating a running stream must keep it running with the new format, got "
        f"State={again['State']!r} OutputFormat={again['OutputFormat']!r}"
    )


def _unbound_arns(ctx) -> tuple[str, str]:
    """A well-formed same-region Firehose ARN and role ARN; CloudWatch does not resolve either."""
    return (
        f"arn:aws:firehose:{ctx.region}:{ctx.account}:deliverystream/sim2real-mstrx-unbound",
        f"arn:aws:iam::{ctx.account}:role/sim2real-mstrx-unbound",
    )


def _list_streams(cw) -> list[dict]:
    """Every ListMetricStreams entry, following NextToken."""
    out, token = [], None
    while True:
        page = cw.list_metric_streams(**({"NextToken": token} if token else {}))
        out.extend(page["Entries"])
        token = page.get("NextToken")
        if not token:
            return out


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Bounded poll; raises AssertionError quoting the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
