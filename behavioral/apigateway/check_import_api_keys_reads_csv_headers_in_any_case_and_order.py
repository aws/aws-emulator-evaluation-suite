"""import-api-keys-reads-csv-headers-in-any-case-and-order."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-api-keys-reads-csv-headers-in-any-case-and-order"
GROUP = "api-keys"
SERVICES = ["apigateway"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _keys_named(apigw, name: str) -> list:
    """Every API key whose name matches ``name``, with values, across all pages."""
    found, position = [], None
    while True:
        kwargs = {"nameQuery": name, "includeValues": True, "limit": 100}
        if position:
            kwargs["position"] = position
        page = apigw.get_api_keys(**kwargs)
        found.extend(k for k in page.get("items", []) if k["name"] == name)
        position = page.get("position")
        if not position:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ImportApiKeys matches CSV column headers regardless of case and position: a file whose
    headers are reordered and mixed-case yields keys whose name, value, description and enabled
    flag each come from the right column, and an unrecognized column is ignored.
    """
    apigw = ctx.client("apigateway")
    rows = [
        {"name": ctx.unique_name("sim2real-imp-a-"), "value": f"impkeya{uuid.uuid4().hex}",
         "description": "first imported key", "enabled": False, "flag": "FALSE"},
        {"name": ctx.unique_name("sim2real-imp-b-"), "value": f"impkeyb{uuid.uuid4().hex}",
         "description": "second imported key", "enabled": True, "flag": "true"},
    ]
    lines = ["ENABLED,description,TeamCode,kEy,NAME"]
    lines += [f"{r['flag']},{r['description']},ignored-{i},{r['value']},{r['name']}"
              for i, r in enumerate(rows)]
    body = ("\n".join(lines) + "\n").encode("utf-8")

    result = apigw.import_api_keys(body=body, format="csv", failOnWarnings=True)
    ids = list(result.get("ids", []))
    for key_id in ids:
        ctx.on_cleanup(_teardown(lambda k=key_id: apigw.delete_api_key(apiKey=k),
                                 "NotFoundException"))
    assert len(ids) == 2, f"ImportApiKeys returned {len(ids)} id(s), expected 2"
    assert not result.get("warnings"), f"ImportApiKeys warned: {result.get('warnings')!r}"

    by_name = {}
    for key_id in ids:
        got = apigw.get_api_key(apiKey=key_id, includeValue=True)
        by_name[got["name"]] = got
    assert set(by_name) == {r["name"] for r in rows}, (
        f"imported key names {sorted(by_name)!r} are not the NAME column values"
    )
    for r in rows:
        got = by_name[r["name"]]
        assert got["value"] == r["value"], f"{r['name']}: value is not the kEy column's value"
        assert got.get("description") == r["description"], (
            f"{r['name']}: description {got.get('description')!r}, expected {r['description']!r}"
        )
        assert got["enabled"] is r["enabled"], (
            f"{r['name']}: enabled {got['enabled']!r} from ENABLED={r['flag']!r}"
        )

    for r in rows:
        want = [(r["value"], r["enabled"])]
        deadline = time.monotonic() + 60
        while True:
            listed = [(k["value"], k["enabled"]) for k in _keys_named(apigw, r["name"])]
            if listed == want or time.monotonic() > deadline:
                break
            time.sleep(2)
        assert listed == want, (
            f"GetApiKeys for {r['name']} listed {len(listed)} key(s) with enabled "
            f"{[e for _, e in listed]!r}, expected one with enabled {r['enabled']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
