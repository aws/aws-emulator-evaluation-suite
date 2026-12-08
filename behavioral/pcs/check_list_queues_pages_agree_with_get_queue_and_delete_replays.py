"""list-queues-pages-agree-with-get-queue-and-delete-replays."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-queues-pages-agree-with-get-queue-and-delete-replays"
GROUP = "pagination"
SERVICES = ["pcs"]

_CLUSTER_BUDGET_S = 1500.0
_QUEUE_BUDGET_S = 600.0
_GONE_BUDGET_S = 900.0
_FIELDS = ("arn", "clusterId", "createdAt", "id", "modifiedAt", "name", "status")
_QUEUE_GONE = "AWS PCS couldn't find the queue you specified."


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 60.0))


def _poll(read, done, budget_s: float, what: str):
    """Call ``read`` until ``done(value)``; raise naming ``what`` when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached after {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _or_none(fn, key: str):
    try:
        return fn()[key]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_queue(ctx, pcs, cluster_id: str, queue_id: str) -> None:
    """Delete the queue once it settles and wait until it is gone, so the cluster can go next."""
    def read():
        return _or_none(lambda: pcs.get_queue(clusterIdentifier=cluster_id, queueIdentifier=queue_id), "queue")

    queue = _poll(read, lambda q: q is None or q["status"] not in ("CREATING", "UPDATING"),
                  _budget(ctx, _QUEUE_BUDGET_S), "a settled queue")
    if queue is not None and queue["status"] != "DELETING":
        try:
            pcs.delete_queue(clusterIdentifier=cluster_id, queueIdentifier=queue_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _poll(read, lambda q: q is None, _budget(ctx, _QUEUE_BUDGET_S), "queue deletion")


def _drop_cluster(ctx, pcs, cluster_id: str) -> None:
    """Delete the cluster once it settles and wait until it is gone."""
    def read():
        return _or_none(lambda: pcs.get_cluster(clusterIdentifier=cluster_id), "cluster")

    cluster = _poll(read, lambda c: c is None or c["status"] not in ("CREATING", "UPDATING"),
                    _budget(ctx, _CLUSTER_BUDGET_S), "a settled cluster")
    if cluster is not None and cluster["status"] != "DELETING":
        try:
            pcs.delete_cluster(clusterIdentifier=cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _poll(read, lambda c: c is None, _budget(ctx, _GONE_BUDGET_S), "cluster deletion")


def _pages(pcs, cluster_id: str, size: int) -> list[list[dict]]:
    pages, token = [], None
    for _ in range(20):
        kwargs = {"clusterIdentifier": cluster_id, "maxResults": size}
        if token:
            kwargs["nextToken"] = token
        page = pcs.list_queues(**kwargs)
        pages.append(page["queues"])
        token = page.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListQueues with maxResults={size} still returned a nextToken after 20 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListQueues paged by one equals the unpaged list with no repeats, each item carrying and agreeing with
    GetQueue on every summary field; while a queue deletes, DeleteQueue with its first token or a new one
    returns an empty result, and once gone GetQueue, ListQueues and a further delete no longer find it."""
    pcs = ctx.client("pcs")
    net = ctx.network()
    cluster_name = ctx.unique_name("sim2real-qpage").replace("_", "-")[:40]
    cluster_id = pcs.create_cluster(
        clusterName=cluster_name,
        scheduler={"type": "SLURM", "version": "25.05"},
        size="SMALL",
        networking={"subnetIds": [net.subnet_ids[0]], "securityGroupIds": [net.security_group_id]},
        clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )["cluster"]["id"]
    ctx.on_cleanup(lambda cid=cluster_id: _drop_cluster(ctx, pcs, cid))
    assert re.match(r"^pcs_[a-z0-9]+$", cluster_id), f"cluster id {cluster_id!r} is not shaped pcs_<id>"
    cluster = _poll(lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"],
                    lambda c: c["status"] in ("ACTIVE", "CREATE_FAILED"),
                    _budget(ctx, _CLUSTER_BUDGET_S), "an ACTIVE cluster")
    assert cluster["status"] == "ACTIVE", f"cluster reached {cluster['status']!r}, expected ACTIVE"

    queue_ids = []
    for i in range(3):
        queue = pcs.create_queue(
            clusterIdentifier=cluster_id,
            queueName=ctx.unique_name(f"sim2real-q{i}-"),
            clientToken=str(uuid.uuid4()),
            tags={"sim2real": CHECK},
        )["queue"]
        ctx.on_cleanup(lambda qid=queue["id"]: _drop_queue(ctx, pcs, cluster_id, qid))
        assert re.match(r"^pcs_[a-z0-9]+$", queue["id"]), f"queue id {queue['id']!r} is not shaped pcs_<id>"
        queue_ids.append(queue["id"])
    for qid in queue_ids:
        queue = _poll(lambda q=qid: pcs.get_queue(clusterIdentifier=cluster_id, queueIdentifier=q)["queue"],
                      lambda q: q["status"] in ("ACTIVE", "CREATE_FAILED"),
                      _budget(ctx, _QUEUE_BUDGET_S), "an ACTIVE queue")
        assert queue["status"] == "ACTIVE", f"a queue reached {queue['status']!r}, expected ACTIVE"

    whole = _pages(pcs, cluster_id, 100)
    assert len(whole) == 1, f"ListQueues with maxResults=100 took {len(whole)} pages for 3 queues"
    unpaged = whole[0]
    assert sorted(q["id"] for q in unpaged) == sorted(queue_ids), (
        f"the unpaged list holds {len(unpaged)} queue(s), not exactly the 3 created"
    )
    pages = _pages(pcs, cluster_id, 1)
    assert all(len(p) <= 1 for p in pages), f"a maxResults=1 page held more: {[len(p) for p in pages]!r}"
    paged = [q["id"] for p in pages for q in p]
    assert len(paged) == len(set(paged)), f"paging returned a queue twice: {len(paged)} items, {len(set(paged))} distinct"
    assert sorted(paged) == sorted(queue_ids), f"paging returned {len(paged)} queue(s), not exactly the 3 created"

    for item in unpaged:
        missing = [f for f in _FIELDS if not item.get(f)]
        assert not missing, f"a ListQueues item lacks {missing}"
        arn_re = (rf"^arn:aws[a-z-]*:pcs:{re.escape(ctx.region)}:{ctx.account}:"
                  rf"cluster/{re.escape(cluster_id)}/queue/{re.escape(item['id'])}$")
        assert re.match(arn_re, item["arn"]), f"a listed queue arn {item['arn']!r} does not match {arn_re!r}"
        assert item["status"] == "ACTIVE", f"a listed queue is {item['status']!r}, expected ACTIVE"
        got = pcs.get_queue(clusterIdentifier=cluster_id, queueIdentifier=item["id"])["queue"]
        diff = {f: (item.get(f), got.get(f)) for f in _FIELDS if item.get(f) != got.get(f)}
        assert not diff, f"ListQueues and GetQueue disagree on {sorted(diff)}: {diff!r}"
        assert item["clusterId"] == cluster_id, "a listed queue names another cluster"

    gone_id = queue_ids[0]
    delete_token = str(uuid.uuid4())
    out = pcs.delete_queue(clusterIdentifier=cluster_id, queueIdentifier=gone_id, clientToken=delete_token)
    out.pop("ResponseMetadata", None)
    assert out == {}, f"DeleteQueue returned {out!r}, expected an empty result"
    again = pcs.delete_queue(clusterIdentifier=cluster_id, queueIdentifier=gone_id, clientToken=delete_token)
    again.pop("ResponseMetadata", None)
    assert again == out, f"the same-token DeleteQueue returned {again!r}, the first returned {out!r}"
    fresh = pcs.delete_queue(clusterIdentifier=cluster_id, queueIdentifier=gone_id, clientToken=str(uuid.uuid4()))
    fresh.pop("ResponseMetadata", None)
    assert fresh == {}, f"a new-token DeleteQueue while the queue deletes returned {fresh!r}, expected an empty result"

    _poll(lambda: _or_none(lambda: pcs.get_queue(clusterIdentifier=cluster_id, queueIdentifier=gone_id), "queue"),
          lambda q: q is None, _budget(ctx, _QUEUE_BUDGET_S), "queue deletion")
    got = _refusal(lambda: pcs.get_queue(clusterIdentifier=cluster_id, queueIdentifier=gone_id))
    assert got == ("ResourceNotFoundException", _QUEUE_GONE), f"GetQueue on the deleted queue gave {got!r}"
    left = sorted(q["id"] for p in _pages(pcs, cluster_id, 100) for q in p)
    assert left == sorted(queue_ids[1:]), f"after the delete ListQueues holds {len(left)} queue(s), expected the other 2"
    got = _refusal(lambda: pcs.delete_queue(clusterIdentifier=cluster_id, queueIdentifier=gone_id,
                                            clientToken=str(uuid.uuid4())))
    assert got == ("ResourceNotFoundException", _QUEUE_GONE), f"a new-token DeleteQueue after deletion gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
