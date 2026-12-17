"""query-definition-update-keeps-created-at-and-advances-updated-at."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "query-definition-update-keeps-created-at-and-advances-updated-at"
GROUP = "metric-data-query-definitions"
SERVICES = ["cloudwatch"]

_SQL = 'SELECT MAX(NetworkIn) FROM SCHEMA("AWS/EC2", InstanceId)'
_MATH = "AVG(METRICS())"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _summary(cw, def_id: str):
    """The ListMetricDataQueryDefinitions summary for ``def_id``, read across every page."""
    kwargs = {"MaxResults": 100}
    while True:
        page = cw.list_metric_data_query_definitions(**kwargs)
        for item in page["Items"]:
            if item["Id"] == def_id:
                return item
        token = page.get("NextToken")
        if not token:
            return None
        kwargs["NextToken"] = token


def _summary_with_path(ctx, cw, def_id: str, path: str):
    """Poll the listing until the summary of ``def_id`` shows ``path``; raise when time runs out."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 30.0))
    last = None
    while True:
        last = _summary(cw, def_id)
        if last is not None and last["Path"] == path:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"the listing never showed the updated path; last summary {last!r}")
        time.sleep(1.0)


def _create(ctx, cw, path: str, expression: str, kind: str) -> dict:
    out = cw.put_metric_data_query_definition(
        Path=path, Expression=expression, Type=kind,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    def_id = out["Id"]
    ctx.on_cleanup(lambda i=def_id: cw.delete_metric_data_query_definition(Id=i))
    assert _UUID.match(def_id), f"create returned an Id that is not a UUID: {def_id!r}"
    return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An update by Id replaces path, expression and type, keeps CreatedAt and moves UpdatedAt
    forward; the listing summary agrees with the read and the old path is free for a new definition.
    """
    cw = ctx.client("cloudwatch")
    folder = ctx.unique_name("sim2real-behav-qdef-")
    first_path, second_path = f"{folder}/net/max", f"{folder}/net/avg"

    created = _create(ctx, cw, first_path, _SQL, "SQL")
    def_id = created["Id"]
    assert created["Path"] == first_path and created["Type"] == "SQL", (
        f"create echoed path {created['Path']!r} type {created['Type']!r}"
    )
    arn_suffix = f":{ctx.account}:metric-query-definition/{def_id}"
    assert created["Arn"].startswith("arn:") and created["Arn"].endswith(arn_suffix), (
        f"create returned an ARN not of the form arn:...{arn_suffix}: {created['Arn']!r}"
    )

    before = cw.get_metric_data_query_definition(Id=def_id)
    assert before["CreatedAt"] == created["CreatedAt"], (
        f"read CreatedAt {before['CreatedAt']!r} differs from the create's {created['CreatedAt']!r}"
    )
    assert before["UpdatedAt"] >= before["CreatedAt"], (
        f"UpdatedAt {before['UpdatedAt']!r} precedes CreatedAt {before['CreatedAt']!r}"
    )

    cw.put_metric_data_query_definition(
        Id=def_id, Path=second_path, Expression=_MATH, Type="METRIC_MATH"
    )
    after = cw.get_metric_data_query_definition(Id=def_id)
    got = (after["Id"], after["Path"], after["Expression"], after["Type"])
    assert got == (def_id, second_path, _MATH, "METRIC_MATH"), (
        f"after the update the read shows path {got[1]!r} expression {got[2]!r} type {got[3]!r}"
    )
    assert after["CreatedAt"] == before["CreatedAt"], (
        f"the update changed CreatedAt from {before['CreatedAt']!r} to {after['CreatedAt']!r}"
    )
    assert after["UpdatedAt"] > before["UpdatedAt"], (
        f"the update left UpdatedAt at {after['UpdatedAt']!r}; before it was {before['UpdatedAt']!r}"
    )

    summary = _summary_with_path(ctx, cw, def_id, second_path)
    assert summary["Type"] == "METRIC_MATH", f"the summary type is {summary['Type']!r}"
    assert summary["UpdatedAt"] == after["UpdatedAt"], (
        f"summary UpdatedAt {summary['UpdatedAt']!r} differs from the read's {after['UpdatedAt']!r}"
    )
    assert "Expression" not in summary, f"the summary carries an expression: {sorted(summary)!r}"

    reused = _create(ctx, cw, first_path, _SQL, "SQL")
    assert reused["Id"] != def_id, "a new definition on the released path reused the moved Id"
    assert reused["Path"] == first_path, f"the new definition's path is {reused['Path']!r}"
    moved = cw.get_metric_data_query_definition(Id=def_id)
    assert moved["Path"] == second_path, (
        f"creating on the released path moved the updated definition to {moved['Path']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
