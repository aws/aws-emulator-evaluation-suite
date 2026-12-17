"""metric-data-query-definition-duplicate-path-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-data-query-definition-duplicate-path-rejected"
GROUP = "metric-data-query-definitions"
SERVICES = ["cloudwatch"]

_PROMQL = 'sum(rate(http_requests_total{job="web"}[5m]))'
_MATH = "AVG(METRICS())"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _ids_at(cw, path: str) -> list:
    ids = []
    kwargs = {"MaxResults": 100}
    while True:
        page = cw.list_metric_data_query_definitions(**kwargs)
        ids.extend(item["Id"] for item in page["Items"] if item["Path"] == path)
        if not page.get("NextToken"):
            return sorted(ids)
        kwargs["NextToken"] = page["NextToken"]


def _await_ids_at(cw, path: str, wanted: str) -> list:
    """The ids listed at ``path``, polled until ``wanted`` is among them or a deadline passes."""
    deadline = time.monotonic() + 60
    ids = _ids_at(cw, path)
    while wanted not in ids:
        assert time.monotonic() < deadline, f"the definition never listed at its path; got {len(ids)} ids"
        time.sleep(2)
        ids = _ids_at(cw, path)
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A path is unique per account and Region: a create or an update onto a path another
    definition holds is refused with ConflictException and changes nothing, and once the holder is
    deleted the identical create succeeds, and once that one is deleted the identical update does.
    """
    cw = ctx.client("cloudwatch")
    folder = ctx.unique_name("sim2real-qdef-dup")
    taken = f"{folder}/shared/rps"
    spare = f"{folder}/shared/rps-avg"

    def create(path: str, expression: str, kind: str) -> str:
        def_id = cw.put_metric_data_query_definition(
            Path=path, Expression=expression, Type=kind,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Id"]
        ctx.on_cleanup(
            _teardown(
                lambda i=def_id: cw.delete_metric_data_query_definition(Id=i),
                "ResourceNotFoundException",
            )
        )
        assert re.fullmatch(r"[a-zA-Z0-9-]{1,64}", def_id), f"generated Id has shape {len(def_id)} chars"
        return def_id

    holder = create(taken, _PROMQL, "PROMQL")

    conflict = ("ConflictException", f"A query with path '{taken}' already exists.")
    got = _refused(
        lambda: cw.put_metric_data_query_definition(Path=taken, Expression=_MATH, Type="METRIC_MATH")
    )
    assert got == conflict, f"a second create on a taken path answered {got!r}, expected {conflict!r}"
    listed = _await_ids_at(cw, taken, holder)
    assert listed == [holder], f"the refused create left {len(listed)} definitions on the path"

    other = create(spare, _MATH, "METRIC_MATH")
    got = _refused(
        lambda: cw.put_metric_data_query_definition(
            Id=other, Path=taken, Expression=_MATH, Type="METRIC_MATH"
        )
    )
    assert got == conflict, f"an update onto a taken path answered {got!r}, expected {conflict!r}"
    kept = cw.get_metric_data_query_definition(Id=other)
    assert (kept["Path"], kept["Type"]) == (spare, "METRIC_MATH"), (
        f"the refused update changed the definition to {kept['Path']!r}, {kept['Type']!r}"
    )
    held = cw.get_metric_data_query_definition(Id=holder)
    assert (held["Path"], held["Expression"]) == (taken, _PROMQL), (
        f"the holder changed to {held['Path']!r}, {held['Expression']!r}"
    )

    cw.delete_metric_data_query_definition(Id=holder)
    reborn = create(taken, _MATH, "METRIC_MATH")
    assert reborn not in (holder, other), "the create on the freed path returned an existing Id"
    again = cw.get_metric_data_query_definition(Id=reborn)
    assert (again["Path"], again["Type"]) == (taken, "METRIC_MATH"), (
        f"the create on the freed path read back as {again['Path']!r}, {again['Type']!r}"
    )

    cw.delete_metric_data_query_definition(Id=reborn)
    moved = cw.put_metric_data_query_definition(
        Id=other, Path=taken, Expression=_MATH, Type="METRIC_MATH"
    )
    assert moved["Id"] == other, "the update onto the freed path returned another Id"
    assert cw.get_metric_data_query_definition(Id=other)["Path"] == taken, (
        "after the path was freed the update onto it did not take"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
