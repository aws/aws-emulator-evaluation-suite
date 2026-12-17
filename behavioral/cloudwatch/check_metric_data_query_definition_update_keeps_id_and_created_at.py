"""metric-data-query-definition-update-keeps-id-and-created-at."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-data-query-definition-update-keeps-id-and-created-at"
GROUP = "metric-data-query-definitions"
SERVICES = ["cloudwatch"]

_SQL = 'SELECT AVG(CPUUtilization) FROM SCHEMA("AWS/EC2", InstanceId)'
_MATH = "SUM(METRICS())"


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


def _summaries(cw, wanted: set) -> dict:
    out = {}
    kwargs = {"MaxResults": 100}
    while True:
        page = cw.list_metric_data_query_definitions(**kwargs)
        for item in page["Items"]:
            if item["Id"] in wanted:
                out[item["Id"]] = item
        if not page.get("NextToken"):
            return out
        kwargs["NextToken"] = page["NextToken"]


def _await_summary(cw, def_id: str, ready) -> dict:
    deadline = time.monotonic() + 60
    got = _summaries(cw, {def_id}).get(def_id)
    while not ready(got):
        assert time.monotonic() < deadline, f"list summary for the definition stayed {got!r}"
        time.sleep(2)
        got = _summaries(cw, {def_id}).get(def_id)
    return got


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutMetricDataQueryDefinition with its Id replaces path, expression and type in place: the Id,
    ARN and CreatedAt stay, Get and List show the new values, and the old path becomes free.
    """
    cw = ctx.client("cloudwatch")
    folder = ctx.unique_name("sim2real-qdef")
    first_path = f"{folder}/web/latency"
    second_path = f"{folder}/web/total"

    created = cw.put_metric_data_query_definition(
        Path=first_path, Expression=_SQL, Type="SQL", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    def_id = created["Id"]
    ctx.on_cleanup(_teardown(lambda: cw.delete_metric_data_query_definition(Id=def_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-]{1,64}", def_id), f"generated Id has shape {len(def_id)} chars"
    arn_shape = rf"arn:aws[a-z-]*:cloudwatch:{ctx.region}:{ctx.account}:metric-query-definition/{def_id}"
    assert re.fullmatch(arn_shape, created["Arn"]), "the create's Arn is not the definition's ARN"
    assert (created["Path"], created["Expression"], created["Type"]) == (first_path, _SQL, "SQL"), (
        f"the create echoed path/expression/type {created['Path']!r}, {created['Expression']!r}, "
        f"{created['Type']!r}"
    )

    before = cw.get_metric_data_query_definition(Id=def_id)
    assert (before["Path"], before["Expression"], before["Type"]) == (first_path, _SQL, "SQL"), (
        f"Get returned {before['Path']!r}, {before['Expression']!r}, {before['Type']!r}"
    )
    assert before["Arn"] == created["Arn"], "Get returned a different Arn than the create"

    updated = cw.put_metric_data_query_definition(
        Id=def_id, Path=second_path, Expression=_MATH, Type="METRIC_MATH"
    )
    assert updated["Id"] == def_id, "an update naming the Id returned a different Id"

    after = cw.get_metric_data_query_definition(Id=def_id)
    assert (after["Path"], after["Expression"], after["Type"]) == (
        second_path, _MATH, "METRIC_MATH",
    ), f"after the update Get returned {after['Path']!r}, {after['Expression']!r}, {after['Type']!r}"
    assert after["Arn"] == created["Arn"], "the update changed the definition's Arn"
    assert after["CreatedAt"] == before["CreatedAt"], (
        f"the update moved CreatedAt from {before['CreatedAt']!r} to {after['CreatedAt']!r}"
    )
    assert after["UpdatedAt"] >= before["UpdatedAt"], (
        f"UpdatedAt went backwards: {before['UpdatedAt']!r} then {after['UpdatedAt']!r}"
    )

    summary = _await_summary(cw, def_id, lambda s: s is not None and s["Path"] == second_path)
    assert (summary["Path"], summary["Type"]) == (second_path, "METRIC_MATH"), (
        f"the list summary shows {summary!r}"
    )
    assert "Expression" not in summary, "the list summary carries the expression"

    reuse = cw.put_metric_data_query_definition(Path=first_path, Expression=_SQL, Type="SQL")
    reuse_id = reuse["Id"]
    ctx.on_cleanup(_teardown(lambda: cw.delete_metric_data_query_definition(Id=reuse_id), "ResourceNotFoundException"))
    assert reuse_id != def_id, "a create on the freed path reused the updated definition's Id"
    assert cw.get_metric_data_query_definition(Id=reuse_id)["Path"] == first_path, (
        "the new definition on the freed path does not read back that path"
    )

    cw.delete_metric_data_query_definition(Id=def_id)
    code, msg = _refused(lambda: cw.get_metric_data_query_definition(Id=def_id))
    assert (code, msg) == ("ResourceNotFoundException", f"No query found with id '{def_id}'."), (
        f"Get of the deleted definition answered {(code, msg)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
