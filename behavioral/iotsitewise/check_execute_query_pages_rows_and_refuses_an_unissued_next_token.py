"""execute-query-pages-rows-and-refuses-an-unissued-next-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-query-pages-rows-and-refuses-an-unissued-next-token"
GROUP = "data-plane"
SERVICES = ["iotsitewise"]

_FORGED_TOKEN = "c2ltdWxhdGVkLXBhZ2UtdG9rZW4="


def _until(read, accept, what, budget_s=180.0):
    """Re-read until ``accept`` holds; raises naming ``what`` and the last read on timeout."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if accept(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {seen!r}")
        time.sleep(2)


def _refusal(call):
    """(code, message) of the refused ``call``; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_asset(sw, asset_id):
    """Delete the asset and wait until it is gone, so its model can be deleted after it."""
    try:
        sw.delete_asset(assetId=asset_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    stop = time.monotonic() + 50
    while time.monotonic() < stop:
        try:
            sw.describe_asset(assetId=asset_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(1)
    raise AssertionError("asset still present 50s after DeleteAsset")


def _drop_model(sw, model_id):
    try:
        sw.delete_asset_model(assetModelId=model_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ExecuteQuery walks a result one row per page with no row repeated or lost, and refuses a
    nextToken it never issued while the token it did issue still resumes the walk.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/APIReference/API_ExecuteQuery.html
    """
    sw = ctx.client("iotsitewise")
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-pgq-model-"),
        assetModelProperties=[{"name": "Pressure", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda mid=model_id: _drop_model(sw, mid))
    state = _until(
        lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
        lambda s: s in ("ACTIVE", "FAILED"),
        "asset model terminal state",
    )
    assert state == "ACTIVE", f"asset model settled {state!r}, expected 'ACTIVE'"

    created = []
    for n in range(3):
        asset_id = sw.create_asset(
            assetName=ctx.unique_name(f"sim2real-pgq-{n}-"), assetModelId=model_id,
            tags={"sim2real": CHECK},
        )["assetId"]
        ctx.on_cleanup(lambda aid=asset_id: _drop_asset(sw, aid))
        created.append(asset_id)
    for asset_id in created:
        state = _until(
            lambda aid=asset_id: sw.describe_asset(assetId=aid)["assetStatus"]["state"],
            lambda s: s in ("ACTIVE", "FAILED"),
            "asset terminal state",
        )
        assert state == "ACTIVE", f"asset settled {state!r}, expected 'ACTIVE'"

    statement = f"SELECT a.asset_id FROM asset a WHERE a.asset_model_id = '{model_id}'"
    _until(
        lambda: sw.execute_query(queryStatement=statement)["rows"],
        lambda rows: len(rows) == 3,
        "all three assets visible to ExecuteQuery",
    )

    walked, token, first_token = [], None, None
    for _ in range(6):
        kwargs = {"queryStatement": statement, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = sw.execute_query(**kwargs)
        assert len(page["rows"]) <= 1, f"maxResults=1 returned {len(page['rows'])} rows"
        walked += [row["data"][0]["scalarValue"] for row in page["rows"]]
        token = page.get("nextToken")
        if first_token is None:
            first_token = token
        if not token:
            break
    assert token is None, f"the walk still had a nextToken after {len(walked)} rows"
    assert len(walked) == len(set(walked)), f"a row repeated across pages: {walked!r}"
    assert sorted(walked) == sorted(created), (
        f"the pages held {len(walked)} asset ids, {len(set(walked) & set(created))} of the 3 created"
    )
    assert first_token, "the first one-row page of a three-row result carried no nextToken"

    got = _refusal(lambda: sw.execute_query(queryStatement=statement, maxResults=1, nextToken=_FORGED_TOKEN))
    assert got == ("InvalidRequestException", "Invalid pagination token encountered"), (
        f"an unissued nextToken was answered {got!r}"
    )

    resumed = sw.execute_query(queryStatement=statement, nextToken=first_token)
    rest = [row["data"][0]["scalarValue"] for row in resumed["rows"]]
    assert len(rest) == 2 and set(rest) < set(created) and walked[0] not in rest, (
        f"resuming from the issued token returned {len(rest)} rows; expected the 2 after the first page"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
