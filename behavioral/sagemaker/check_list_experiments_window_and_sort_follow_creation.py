"""list-experiments-window-and-sort-follow-creation."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-experiments-window-and-sort-follow-creation"
GROUP = "experiments"
SERVICES = ["sagemaker"]

_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:[0-9]{12}:experiment/(.+)$")


def _gone_ok(undo, *codes: str):
    """Cleanup that treats only the listed codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _walk(sm, page_size: int = 100, until=None, **filters) -> tuple[list[dict], int]:
    """Every summary ListExperiments pages out ``page_size`` at a time, and the largest page;
    stops early once ``until(names_seen)`` holds."""
    out: list[dict] = []
    largest = 0
    token = None
    for _ in range(60):
        kwargs = dict(filters, MaxResults=page_size)
        if token:
            kwargs["NextToken"] = token
        page = sm.list_experiments(**kwargs)
        largest = max(largest, len(page["ExperimentSummaries"]))
        out.extend(page["ExperimentSummaries"])
        token = page.get("NextToken")
        if not token or (until and until({x["ExperimentName"] for x in out})):
            return out, largest
    raise AssertionError(f"ListExperiments was still paging after 60 pages ({len(out)} summaries)")


def _settle(ctx, read, want, what: str):
    """Re-read until ``want(result)`` holds; raise with the last result when the wait runs out."""
    left = ctx.time_left()
    wait_budget_s = min(90.0, max(10.0, left - 30.0)) if left is not None else 90.0
    end = time.monotonic() + wait_budget_s
    while True:
        got = read()
        if want(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{what} never held within {wait_budget_s:.0f}s; last read {got!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListExperiments returns the check's experiments inside a CreatedAfter/CreatedBefore window,
    leaves out one created before CreatedAfter or after CreatedBefore, orders them by name or by
    creation time as asked, and drops one once deleted.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_ListExperiments.html
    """
    sm = ctx.client("sagemaker")
    stem = ctx.unique_name("sim2real-explst-")
    # Created in the reverse of name order, so the two sort keys disagree.
    late_name, early_name = f"{stem}-a", f"{stem}-b"

    arns = {}
    first = sm.create_experiment(
        ExperimentName=early_name,
        DisplayName="labelled-second",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _gone_ok(lambda: sm.delete_experiment(ExperimentName=early_name), "ResourceNotFound")
    )
    arns[early_name] = first["ExperimentArn"]
    second = sm.create_experiment(
        ExperimentName=late_name, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _gone_ok(lambda: sm.delete_experiment(ExperimentName=late_name), "ResourceNotFound")
    )
    arns[late_name] = second["ExperimentArn"]
    for exp, arn in arns.items():
        m = _ARN.match(arn)
        assert m and m.group(1) == exp, f"CreateExperiment answered an ARN of unexpected shape: {arn!r}"

    described = {n: sm.describe_experiment(ExperimentName=n) for n in (early_name, late_name)}
    assert described[early_name]["CreationTime"] < described[late_name]["CreationTime"], (
        f"the experiment created first has CreationTime {described[early_name]['CreationTime']!r}, "
        f"not before the second's {described[late_name]['CreationTime']!r}"
    )
    early_at, late_at = described[early_name]["CreationTime"], described[late_name]["CreationTime"]
    # Bounds hugging the two creations, so other experiments in the account rarely fall inside.
    lo, hi = early_at - datetime.timedelta(seconds=1), late_at + datetime.timedelta(seconds=1)
    own = set(arns)

    def by_name():
        return _walk(
            sm, 1, until=own.issubset, CreatedAfter=lo, CreatedBefore=hi,
            SortBy="Name", SortOrder="Ascending",
        )

    rows, largest = _settle(
        ctx, by_name, lambda r: own <= {s["ExperimentName"] for s in r[0]}, "both experiments listed"
    )
    assert largest <= 1, f"MaxResults=1 still returned a page of {largest} summaries"
    mine = [s for s in rows if s["ExperimentName"] in own]
    assert [s["ExperimentName"] for s in mine] == [late_name, early_name], (
        f"SortBy=Name Ascending listed the experiments as {[s['ExperimentName'] for s in mine]!r}"
    )
    for s in mine:
        exp = s["ExperimentName"]
        assert s["ExperimentArn"] == arns[exp], (
            f"summary of {exp!r} carries ARN {s['ExperimentArn']!r}, not the created one"
        )
        assert s["CreationTime"] == described[exp]["CreationTime"], (
            f"summary of {exp!r} has CreationTime {s['CreationTime']!r}, DescribeExperiment "
            f"{described[exp]['CreationTime']!r}"
        )
    labels = {s["ExperimentName"]: s.get("DisplayName") for s in mine}
    assert labels == {early_name: "labelled-second", late_name: late_name}, (
        f"summaries carry display names {labels!r}; an unset DisplayName shows the experiment name"
    )

    by_time, _ = _walk(
        sm, CreatedAfter=lo, CreatedBefore=hi, SortBy="CreationTime", SortOrder="Ascending"
    )
    order = [s["ExperimentName"] for s in by_time if s["ExperimentName"] in own]
    assert order == [early_name, late_name], (
        f"SortBy=CreationTime Ascending listed the experiments as {order!r}"
    )

    # A CreatedAfter between the two creations keeps the later experiment and drops the earlier.
    split = early_at + (late_at - early_at) / 2
    after_split, _ = _walk(sm, CreatedAfter=split, CreatedBefore=hi)
    seen = own & {s["ExperimentName"] for s in after_split}
    assert seen == {late_name}, (
        f"CreatedAfter between the two creations listed {sorted(seen)!r}; "
        f"expected only the later experiment {late_name!r}"
    )

    before, _ = _walk(sm, CreatedAfter=lo - datetime.timedelta(minutes=1), CreatedBefore=lo)
    leaked = own & {s["ExperimentName"] for s in before}
    assert not leaked, f"a window closing before their creation still listed {sorted(leaked)!r}"

    sm.delete_experiment(ExperimentName=late_name)
    remaining, _ = _settle(
        ctx,
        lambda: _walk(sm, CreatedAfter=lo, CreatedBefore=hi),
        lambda r: late_name not in {s["ExperimentName"] for s in r[0]},
        "the deleted experiment leaving the listing",
    )
    assert early_name in {s["ExperimentName"] for s in remaining}, (
        "deleting one experiment also removed the other from ListExperiments"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
