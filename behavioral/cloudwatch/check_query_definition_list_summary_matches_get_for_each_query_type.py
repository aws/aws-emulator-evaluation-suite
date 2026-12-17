"""query-definition-list-summary-matches-get-for-each-query-type."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-definition-list-summary-matches-get-for-each-query-type"
GROUP = "relation"
SERVICES = ["cloudwatch"]

_SUMMARY_FIELDS = ("Id", "Path", "Type", "UpdatedAt")
_EXPRESSIONS = {
    "SQL": 'SELECT AVG(CPUUtilization) FROM SCHEMA("AWS/EC2", InstanceId) GROUP BY InstanceId',
    "METRIC_MATH": "SUM(METRICS())",
    "PROMQL": 'avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[10m]))',
}
_LIST_WAIT_S = 90
_ID_SHAPE = re.compile(r"[a-zA-Z0-9-]{1,64}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(cw) -> dict:
    """Every ListMetricDataQueryDefinitions summary in the account, keyed by Id, all pages."""
    out: dict = {}
    token = None
    while True:
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = cw.list_metric_data_query_definitions(**kwargs)
        for item in page["Items"]:
            out[item["Id"]] = item
        token = page.get("NextToken")
        if not token:
            return out


def _projection(record: dict) -> tuple:
    return tuple(record.get(field) for field in _SUMMARY_FIELDS)


def _until_listed(ctx, cw, want: dict, gone: frozenset = frozenset()) -> dict:
    """Poll the listing until each Id in ``want`` lists with that projection and ``gone`` is absent."""
    deadline = time.monotonic() + min(_LIST_WAIT_S, max(5.0, (ctx.time_left() or _LIST_WAIT_S) - 30))
    while True:
        listed = _listed(cw)
        seen = {i: _projection(listed[i]) for i in want if i in listed}
        if seen == want and not (gone & set(listed)):
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the listing never agreed with Get: wanted {want!r}, listed {seen!r}, "
                f"{len(gone & set(listed))} deleted definition(s) still listed"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For a SQL, a metric math and a PromQL definition, each list summary carries the Id, Path,
    Type and UpdatedAt that GetMetricDataQueryDefinition returns, also after an update and a delete.
    """
    cw = ctx.client("cloudwatch")
    stem = ctx.unique_name("sim2real-qdef-rel-")

    ids: dict = {}
    for kind, expression in _EXPRESSIONS.items():
        path = f"{stem}/{kind.lower()}"
        made = cw.put_metric_data_query_definition(
            Path=path, Expression=expression, Type=kind,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        def_id = made["Id"]
        assert _ID_SHAPE.fullmatch(def_id), (
            f"the {kind} create returned an Id of {len(def_id)} characters outside [a-zA-Z0-9-]"
        )
        ctx.on_cleanup(_teardown(
            lambda d=def_id: cw.delete_metric_data_query_definition(Id=d),
            "ResourceNotFoundException",
        ))
        ids[kind] = def_id
        assert (made["Path"], made["Type"], made["Expression"]) == (path, kind, expression), (
            f"the {kind} create echoed {(made['Path'], made['Type'], made['Expression'])!r}"
        )

    assert len(set(ids.values())) == 3, f"three creates returned {len(set(ids.values()))} distinct Ids"

    got = {}
    for kind, def_id in ids.items():
        record = cw.get_metric_data_query_definition(Id=def_id)
        assert (record["Id"], record["Path"], record["Type"], record["Expression"]) == (
            def_id, f"{stem}/{kind.lower()}", kind, _EXPRESSIONS[kind]
        ), f"Get of the {kind} definition returned {(record['Path'], record['Type'])!r}"
        got[def_id] = _projection(record)

    _until_listed(ctx, cw, got)

    moved = ids["PROMQL"]
    before = cw.get_metric_data_query_definition(Id=moved)
    new_path = f"{stem}/moved"
    cw.put_metric_data_query_definition(
        Id=moved, Path=new_path, Expression=_EXPRESSIONS["METRIC_MATH"], Type="METRIC_MATH"
    )
    after = cw.get_metric_data_query_definition(Id=moved)
    assert (after["Path"], after["Type"]) == (new_path, "METRIC_MATH"), (
        f"Get after the update returned {(after['Path'], after['Type'])!r}"
    )
    assert after["UpdatedAt"] >= before["UpdatedAt"], (
        f"the update moved UpdatedAt back from {before['UpdatedAt']!r} to {after['UpdatedAt']!r}"
    )
    got[moved] = _projection(after)
    listed = _until_listed(ctx, cw, got)
    assert listed[moved]["Type"] == "METRIC_MATH", (
        f"the updated summary lists Type {listed[moved]['Type']!r}"
    )

    dropped = ids["SQL"]
    cw.delete_metric_data_query_definition(Id=dropped)
    del got[dropped]
    _until_listed(ctx, cw, got, gone=frozenset({dropped}))
    try:
        cw.get_metric_data_query_definition(Id=dropped)
    except ClientError as exc:
        err = exc.response["Error"]
        code, message = err["Code"], err.get("Message") or ""
        assert code == "ResourceNotFoundException", f"Get of the deleted definition answered {code!r}"
        assert message.replace(dropped, "<id>", 1) == "No query found with id '<id>'.", (
            f"Get of the deleted definition answered the message {message.replace(dropped, '<id>')!r}"
        )
    else:
        raise AssertionError("Get of the deleted definition still answered")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
