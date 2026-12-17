"""js-util-math-random-within-range-stays-inside-its-bounds."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-util-math-random-within-range-stays-inside-its-bounds"
GROUP = "data-plane"
SERVICES = ["appsync"]

_SDL = """
type Query {
  draw(floor: Int!, ceiling: Int!, slots: [Int!]!): String
}
"""

# APPSYNC_JS has no counting for-loop, so the query hands over one list slot per draw.
_HANDLER = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return { payload: ctx.args };
}

export function response(ctx) {
  const span = ctx.result;
  const whole = [];
  const unit = [];
  for (const slot of span.slots) {
    whole.push(util.math.randomWithinRange(span.floor, span.ceiling));
    unit.push(util.math.randomDouble());
  }
  return JSON.stringify({
    whole: whole,
    unit: unit,
    single: util.math.randomWithinRange(span.ceiling, span.ceiling),
  });
}
"""

_DOCUMENT = (
    "query Draw($floor: Int!, $ceiling: Int!, $slots: [Int!]!) "
    "{ draw(floor: $floor, ceiling: $ceiling, slots: $slots) }"
)


def _unless_gone(undo):
    """Run ``undo``; AppSync answers NotFoundException once the resource is already deleted."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return _go


def _schema_active(appsync, api_id: str, limit_s: float = 120.0) -> None:
    stop = time.monotonic() + limit_s
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] == "SUCCESS":
            return
        assert state["status"] != "FAILED", f"schema refused: {state.get('details')!r}"
        assert time.monotonic() < stop, f"schema still {state['status']!r} after {limit_s}s"
        time.sleep(2)


def _unserved(answer) -> bool:
    """A resolver just created can answer a null field with no errors until it propagates."""
    if answer.status_code != 200:
        return False
    body = answer.json()
    return "errors" not in body and all(v is None for v in (body.get("data") or {}).values())


def _send(ctx, graphql_url: str, key: str, variables: dict):
    """POST the document, retrying only while a new key (401) or resolver is still propagating."""
    for attempt in range(8):
        answer = requests.post(
            ctx.endpoint_url(graphql_url),
            json={"query": _DOCUMENT, "variables": variables},
            headers={"x-api-key": key},
            verify=ctx.http_verify,
            timeout=30,
        )
        if answer.status_code != 401 and not _unserved(answer):
            return answer
        time.sleep(min(2**attempt, 8))
    raise AssertionError(f"the field was still not served: HTTP {answer.status_code} {answer.text!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """util.math.randomWithinRange returns integers inside [floor, ceiling] and the ceiling itself
    for a one-value range, and randomDouble returns numbers in [0, 1], all in the query's answer.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/math-helpers-in-util-math.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-rand-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key = appsync.create_api_key(apiId=api_id, description="sim2real random draws")["apiKey"]["id"]
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_api_key(apiId=api_id, id=key)))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode("utf-8"))
    _schema_active(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="dice", type="NONE")
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_data_source(apiId=api_id, name="dice")))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="draw",
        dataSourceName="dice",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_HANDLER,
    )
    ctx.on_cleanup(
        _unless_gone(lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="draw"))
    )

    floor, ceiling, draws = -3, 4, 40
    answer = _send(
        ctx, api["uris"]["GRAPHQL"], key,
        {"floor": floor, "ceiling": ceiling, "slots": list(range(draws))},
    )
    assert answer.status_code == 200, f"HTTP {answer.status_code}: {answer.text!r}"
    body = answer.json()
    assert "errors" not in body, f"the query answered errors: {body.get('errors')!r}"
    got = json.loads(body["data"]["draw"])

    whole, unit = got["whole"], got["unit"]
    assert len(whole) == draws and len(unit) == draws, (
        f"expected {draws} draws of each kind, got {len(whole)} and {len(unit)}"
    )
    not_int = [v for v in whole if not isinstance(v, int) or isinstance(v, bool)]
    assert not_int == [], f"randomWithinRange returned non-integers: {not_int!r}"
    outside = [v for v in whole if not floor <= v <= ceiling]
    assert outside == [], f"randomWithinRange({floor}, {ceiling}) returned {outside!r}"
    bad_unit = [v for v in unit if not isinstance(v, (int, float)) or not 0 <= v <= 1]
    assert bad_unit == [], f"randomDouble returned values outside [0, 1]: {bad_unit!r}"
    # Forty uniform draws over eight integers, or over [0, 1], are never all one value.
    assert len(set(whole)) > 1, f"{draws} randomWithinRange draws were all {whole[0]!r}"
    assert len(set(unit)) > 1, f"{draws} randomDouble draws were all {unit[0]!r}"
    assert got["single"] == ceiling, (
        f"randomWithinRange({ceiling}, {ceiling}) returned {got['single']!r}, not {ceiling}"
    )
    assert sorted(got) == ["single", "unit", "whole"], f"the resolver answered keys {sorted(got)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
