"""concurrent-creates-on-one-path-losers-rejected."""
from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "concurrent-creates-on-one-path-losers-rejected"
GROUP = "metric-data-query-definitions"
SERVICES = ["cloudwatch"]

_WRITERS = 5
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _ids_at(cw, path: str) -> set[str]:
    """Ids of every listed definition whose path is ``path``, read across every page."""
    found: set[str] = set()
    kwargs = {"MaxResults": 100}
    while True:
        page = cw.list_metric_data_query_definitions(**kwargs)
        found.update(item["Id"] for item in page["Items"] if item["Path"] == path)
        token = page.get("NextToken")
        if not token:
            return found
        kwargs["NextToken"] = token


def _listed_until(ctx, cw, path: str, want: set[str]) -> set[str]:
    """Poll the listing until the ids at ``path`` equal ``want``; raise when time runs out."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 30.0))
    while True:
        listed = _ids_at(cw, path)
        if listed == want:
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the listing holds {len(listed)} definition(s) at the shared path, "
                f"expected only the winner"
            )
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Of several creates racing for one path exactly one is stored and every other is refused
    with ConflictException, whatever order the service applies them in.
    """
    cw = ctx.client("cloudwatch")
    path = ctx.unique_name("sim2real-behav-qdef-") + "/shared"
    expressions = [f"MAX(METRICS()) * {n}" for n in range(1, _WRITERS + 1)]

    def create(expression: str):
        try:
            out = cw.put_metric_data_query_definition(
                Path=path, Expression=expression, Type="METRIC_MATH",
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
        except ClientError as exc:
            return "refused", exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
        return "stored", out["Id"], expression

    with ThreadPoolExecutor(max_workers=_WRITERS) as pool:
        outcomes = list(pool.map(create, expressions))
    stored = [o for o in outcomes if o[0] == "stored"]
    for _, def_id, _ in stored:
        ctx.on_cleanup(lambda i=def_id: cw.delete_metric_data_query_definition(Id=i))
    for _, def_id, _ in stored:
        assert _UUID.match(def_id), f"a stored create returned an Id that is not a UUID: {def_id!r}"

    refused = [o for o in outcomes if o[0] == "refused"]
    for _, code, message in refused:
        assert code == "ConflictException", f"a losing create answered code {code!r}"
        assert message.startswith("A query with path '") and message.endswith(
            "' already exists."
        ), f"a losing create answered message {message!r}"
        assert path in message, "a losing create's message does not name the shared path"
    assert len(stored) == 1, (
        f"{len(stored)} of {_WRITERS} creates on one path were stored; refusals {refused!r}"
    )
    winner_id, winner_expr = stored[0][1], stored[0][2]

    got = cw.get_metric_data_query_definition(Id=winner_id)
    assert (got["Path"], got["Expression"]) == (path, winner_expr), (
        f"the stored definition reads path {got['Path']!r} expression {got['Expression']!r}"
    )

    _listed_until(ctx, cw, path, {winner_id})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
