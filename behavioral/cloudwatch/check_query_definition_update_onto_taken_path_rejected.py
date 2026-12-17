"""query-definition-update-onto-taken-path-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-definition-update-onto-taken-path-rejected"
GROUP = "metric-data-query-definitions"
SERVICES = ["cloudwatch"]

_HOLDER_EXPR = "SUM(METRICS())"
_MOVER_EXPR = "MAX(METRICS())"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _templated(got: tuple[str, str], code: str, head: str, tail: str) -> bool:
    """True when ``got`` carries ``code`` and a message ``head`` + run-specific value + ``tail``."""
    return got[0] == code and got[1].startswith(head) and got[1].endswith(tail)


def _create(ctx, cw, path: str, expression: str) -> str:
    out = cw.put_metric_data_query_definition(
        Path=path, Expression=expression, Type="METRIC_MATH",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    def_id = out["Id"]
    ctx.on_cleanup(lambda i=def_id: cw.delete_metric_data_query_definition(Id=i))
    assert _UUID.match(def_id), f"create returned an Id that is not a UUID: {def_id!r}"
    return def_id


def _state(cw, def_id: str) -> tuple[str, str, str]:
    got = cw.get_metric_data_query_definition(Id=def_id)
    return got["Path"], got["Expression"], got["Type"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Updating a definition onto a path another definition holds is refused with ConflictException
    and changes neither; once the holder is deleted the identical update succeeds.
    """
    cw = ctx.client("cloudwatch")
    folder = ctx.unique_name("sim2real-behav-qdef-")
    held, start, free = f"{folder}/held", f"{folder}/start", f"{folder}/free"

    holder = _create(ctx, cw, held, _HOLDER_EXPR)
    mover = _create(ctx, cw, start, _MOVER_EXPR)

    # The legal neighbour: the same update onto a path nobody holds is accepted.
    cw.put_metric_data_query_definition(
        Id=mover, Path=free, Expression=_MOVER_EXPR, Type="METRIC_MATH"
    )
    assert _state(cw, mover) == (free, _MOVER_EXPR, "METRIC_MATH"), (
        f"the update onto a free path read back as {_state(cw, mover)!r}"
    )

    def move_onto_held():
        return cw.put_metric_data_query_definition(
            Id=mover, Path=held, Expression=_MOVER_EXPR, Type="METRIC_MATH"
        )

    got = _refusal(move_onto_held)
    assert _templated(got, "ConflictException", "A query with path '", "' already exists."), (
        f"moving onto a held path answered {got!r}"
    )
    assert held in got[1], "the conflict message does not name the held path"

    assert _state(cw, mover) == (free, _MOVER_EXPR, "METRIC_MATH"), (
        f"the refused update still changed the moving definition: {_state(cw, mover)!r}"
    )
    assert _state(cw, holder) == (held, _HOLDER_EXPR, "METRIC_MATH"), (
        f"the refused update changed the holding definition: {_state(cw, holder)!r}"
    )

    cw.delete_metric_data_query_definition(Id=holder)
    gone = _refusal(lambda: cw.get_metric_data_query_definition(Id=holder))
    assert _templated(gone, "ResourceNotFoundException", "No query found with id '", "'."), (
        f"reading the deleted holder answered {gone!r}"
    )
    assert holder in gone[1], "the not-found message does not name the deleted Id"

    move_onto_held()
    assert _state(cw, mover) == (held, _MOVER_EXPR, "METRIC_MATH"), (
        f"after the holder was deleted the update read back as {_state(cw, mover)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
