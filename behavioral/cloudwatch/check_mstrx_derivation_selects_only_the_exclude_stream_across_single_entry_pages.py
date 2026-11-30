"""mstrx-derivation-selects-only-the-exclude-stream-across-single-entry-pages."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mstrx-derivation-selects-only-the-exclude-stream-across-single-entry-pages"
GROUP = "metric-stream-derivation"
SERVICES = ["cloudwatch"]

_EXCLUDED = ["CPUUtilization", "NetworkIn", "NetworkOut", "DiskReadBytes", "DiskWriteBytes"]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c2")
def run(ctx) -> None:
    """Walking ListMetricStreams with MaxResults=1 and fetching each of an exclude, include and
    filterless stream finds exactly the exclude stream, with its namespace and five metric names.
    """
    cw = ctx.client("cloudwatch")
    firehose_arn, role_arn = _unbound_arns(ctx)
    tok = ctx.unique_name("sim2real-mstrx-drv-")
    common = dict(FirehoseArn=firehose_arn, RoleArn=role_arn, OutputFormat="json")
    shapes = {
        f"{tok}-exclude": {"ExcludeFilters": [{"Namespace": "AWS/EC2", "MetricNames": list(_EXCLUDED)}]},
        f"{tok}-include": {"IncludeFilters": [{"Namespace": "AWS/EC2"}, {"Namespace": "AWS/Lambda"}]},
        f"{tok}-nofilter": {},
    }
    for name, extra in shapes.items():
        ctx.on_cleanup(lambda n=name: _drop_stream(ctx, n))
        cw.put_metric_stream(Name=name, **common, **extra)

    pages, seen = 0, []
    token = None
    while True:
        resp = cw.list_metric_streams(MaxResults=1, **({"NextToken": token} if token else {}))
        entries = resp.get("Entries") or []
        assert len(entries) <= 1, f"MaxResults=1 returned a page of {len(entries)} entries"
        pages += 1
        seen += [e["Name"] for e in entries]
        token = resp.get("NextToken")
        if not token:
            break
        assert pages < 500, "ListMetricStreams kept returning a NextToken for 500 single-entry pages"
    assert len(seen) == len(set(seen)), f"a stream appeared on two pages: {sorted(seen)!r}"
    mine = sorted(n for n in seen if n.startswith(tok))
    assert mine == sorted(shapes), (
        f"the single-entry walk must surface all three streams of this run; it found {mine!r}"
    )

    hits = {}
    for name in mine:
        doc = cw.get_metric_stream(Name=name)
        if doc.get("ExcludeFilters"):
            hits[name] = doc["ExcludeFilters"]
    assert list(hits) == [f"{tok}-exclude"], (
        f"exactly the exclude stream must carry ExcludeFilters; the derivation selected {sorted(hits)!r}"
    )
    first = hits[f"{tok}-exclude"][0]
    assert (first.get("Namespace"), first.get("MetricNames")) == ("AWS/EC2", _EXCLUDED), (
        f"the derived answer must be AWS/EC2 with {_EXCLUDED!r}; it is {first!r}"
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
