"""list-sinks-item-matches-get-sink-for-same-sink."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sinks-item-matches-get-sink-for-same-sink"
GROUP = "relation"
SERVICES = ["oam"]


def _claim_sink(oam, name, labels):
    """CreateSink, waiting out a sink another caller holds in this Region (one sink per Region)."""
    wait = 2.0
    for attempt in range(10):
        try:
            return oam.create_sink(Name=name, Tags=labels)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ServiceQuotaExceededException" or attempt == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 15.0)
    raise AssertionError("unreachable")


def _release_sink(oam, arn):
    try:
        oam.delete_sink(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _listed(oam, arn):
    """Every ListSinks item carrying ``arn``, over all pages."""
    hits, token = [], None
    while True:
        page = oam.list_sinks(**({"NextToken": token} if token else {}))
        hits.extend(i for i in page["Items"] if i["Arn"] == arn)
        token = page.get("NextToken")
        if not token:
            return hits


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "resource:account-singleton:oam-sink")
def run(ctx) -> None:
    """For one sink, the ListSinks item and GetSink agree on Arn, Id and Name; the Id is the ARN's
    sink/<id> resource part, and the item carries no tags though the sink has them.
    """
    oam = ctx.client("oam")
    name = ctx.unique_name("sim2real-oamrel-")
    labels = {"sim2real": CHECK, "role": "monitoring"}
    created = _claim_sink(oam, name, labels)
    arn = created["Arn"]
    ctx.on_cleanup(lambda a=arn: _release_sink(oam, a))

    detail = oam.get_sink(Identifier=arn)
    assert detail["Tags"] == labels, f"GetSink Tags {detail.get('Tags')!r}, created with {labels!r}"
    parts = detail["Arn"].split(":", 5)
    assert len(parts) == 6 and parts[2] == "oam", f"GetSink Arn is not an oam ARN: {detail['Arn']!r}"
    assert parts[3] == ctx.region and parts[4] == ctx.account, (
        f"GetSink Arn region/account {parts[3]!r}/{parts[4]!r}, expected the caller's"
    )
    assert parts[5] == f"sink/{detail['Id']}", f"Arn resource {parts[5]!r} vs Id {detail['Id']!r}"
    assert detail["Name"] == name, f"GetSink Name {detail['Name']!r}, created as {name!r}"

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    hits = _listed(oam, arn)
    while not hits:
        if time.monotonic() > deadline:
            raise AssertionError("the sink never appeared in ListSinks")
        time.sleep(2.0)
        hits = _listed(oam, arn)
    assert len(hits) == 1, f"ListSinks holds the sink {len(hits)} times: {hits!r}"
    item = hits[0]
    view = {k: detail[k] for k in ("Arn", "Id", "Name")}
    assert item == view, f"ListSinks item {item!r} differs from GetSink {view!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
