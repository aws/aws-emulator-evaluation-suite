"""lineage-run-event-links-input-dataset-upstream-of-output."""
from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lineage-run-event-links-input-dataset-upstream-of-output"
GROUP = "lineage"
SERVICES = ["datazone"]

_DOMAIN_ID = re.compile(r"^dzd[-_][a-zA-Z0-9_-]{1,36}$")
_PLAIN_ID = re.compile(r"^[a-zA-Z0-9_-]{1,36}$")

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _exec_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dzln-role-")
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return role["Role"]["Arn"]


def _domain_listed(dz, domain_id: str):
    """The domain's ListDomains status, or None once it no longer appears."""
    for page in dz.get_paginator("list_domains").paginate():
        for item in page["items"]:
            if item["id"] == domain_id:
                return item["status"]
    return None


def _delete_domain_and_wait(dz, domain_id: str) -> None:
    """Delete the domain and poll until it is gone, so its role outlives it."""
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 240
    while True:
        status = _domain_listed(dz, domain_id)
        if status in (None, "DELETED"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still {status!r} after its delete")
        time.sleep(2)


def _domain(ctx, dz) -> str:
    role_arn = _exec_role(ctx)
    name = ctx.unique_name("sim2real-dzln-")
    created = None
    for attempt in range(8):
        try:
            created = dz.create_domain(
                name=name, domainExecutionRole=role_arn, tags={"sim2real": CHECK}
            )
            break
        except ClientError as exc:
            # A freshly created role can take a few seconds before DataZone may assume it.
            if "assume role" not in exc.response["Error"].get("Message", "") or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))
    domain_id = created["id"]
    assert _DOMAIN_ID.match(domain_id), f"CreateDomain returned a {len(domain_id)}-char id of unexpected shape"
    ctx.on_cleanup(lambda did=domain_id: _delete_domain_and_wait(dz, did))
    deadline = time.monotonic() + 300
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            return domain_id
        if status == "CREATION_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"domain did not become AVAILABLE; last status {status!r}")
        time.sleep(2)


def _processed(dz, domain_id: str, event_id: str) -> str:
    """Poll the posted event until DataZone reports a terminal processing status."""
    deadline = time.monotonic() + 240
    while True:
        status = dz.get_lineage_event(domainIdentifier=domain_id, identifier=event_id)[
            "processingStatus"
        ]
        if status in ("SUCCESS", "FAILED"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"lineage event still {status!r} when the wait ran out")
        time.sleep(2)


def _upstream_sources(dz, domain_id: str, node: dict, depth: int = 3) -> dict:
    """``sourceIdentifier -> typeName`` of every node reachable upstream within ``depth`` hops."""
    found: dict = {}
    frontier = [n["id"] for n in node.get("upstreamNodes", [])]
    for _ in range(depth):
        nxt = []
        for node_id in frontier:
            up = dz.get_lineage_node(domainIdentifier=domain_id, identifier=node_id)
            found[up.get("sourceIdentifier")] = up["typeName"]
            nxt.extend(n["id"] for n in up.get("upstreamNodes", []))
        frontier = nxt
    return found


def _run_event(namespace: str, job: str, run_id: str, source: str, target: str) -> bytes:
    """An OpenLineage COMPLETE run event reading ``source`` and writing ``target``."""
    event = {
        "eventType": "COMPLETE",
        "eventTime": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "producer": "https://example.com/lineage-producer",
        "schemaURL": "https://example.com/spec/2-0-2/OpenLineage.json#/$defs/RunEvent",
        "run": {"runId": run_id},
        "job": {"namespace": namespace, "name": job},
        "inputs": [{"namespace": namespace, "name": source}],
        "outputs": [{"namespace": namespace, "name": target}],
    }
    return json.dumps(event).encode()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A posted OpenLineage run event becomes a dataset node keyed by namespace/name whose
    upstream walk reaches the input dataset, while a dataset no event named stays unknown.
    """
    dz = ctx.client("datazone")
    domain_id = _domain(ctx, dz)
    ns = ctx.unique_name("sim2real-ns-")
    source_id, target_id = f"{ns}/orders_raw", f"{ns}/orders_clean"

    missing = (
        "ResourceNotFoundException",
        "The given LineageNode doesn't exist. Try creating LineageNode before accessing it.",
    )
    before = _refusal(lambda: dz.get_lineage_node(domainIdentifier=domain_id, identifier=target_id))
    assert before == missing, f"reading the output dataset before any event gave {before!r}"

    run_id = str(uuid.uuid4())
    posted = dz.post_lineage_event(
        domainIdentifier=domain_id,
        event=_run_event(ns, "nightly-copy", run_id, "orders_raw", "orders_clean"),
    )
    event_id = posted["id"]
    assert _PLAIN_ID.match(event_id), f"PostLineageEvent returned a {len(event_id)}-char id of unexpected shape"
    ctx.on_cleanup(
        _teardown(
            lambda: dz.delete_lineage_event(domainIdentifier=domain_id, identifier=event_id),
            "ResourceNotFoundException",
        )
    )
    status = _processed(dz, domain_id, event_id)
    assert status == "SUCCESS", f"the run event was processed as {status!r}, expected 'SUCCESS'"

    out = dz.get_lineage_node(domainIdentifier=domain_id, identifier=target_id)
    assert _PLAIN_ID.match(out["id"]), f"the output node's generated id has unexpected shape ({len(out['id'])} chars)"
    assert out["sourceIdentifier"] == target_id, (
        f"output node sourceIdentifier is {out.get('sourceIdentifier')!r}, expected {target_id!r}"
    )
    assert (out["typeName"], out["name"]) == ("amazon.datazone.DatasetLineageNodeType", "orders_clean"), (
        f"output node is {out['typeName']!r} named {out.get('name')!r}"
    )
    assert out.get("downstreamNodes", []) == [], (
        f"nothing reads the output dataset, yet it has downstream nodes {out['downstreamNodes']!r}"
    )

    upstream = _upstream_sources(dz, domain_id, out)
    want = {
        f"{ns}.nightly-copy/{run_id}": "amazon.datazone.JobRunLineageNodeType",
        source_id: "amazon.datazone.DatasetLineageNodeType",
    }
    assert upstream == want, f"walking upstream from the output reached {upstream!r}, expected {want!r}"

    by_id = dz.get_lineage_node(domainIdentifier=domain_id, identifier=out["id"])
    assert by_id["sourceIdentifier"] == target_id, (
        f"reading the node by its generated id gave sourceIdentifier {by_id.get('sourceIdentifier')!r}"
    )

    history = dz.list_lineage_node_history(domainIdentifier=domain_id, identifier=target_id)
    versions = [(n["sourceIdentifier"], n["typeName"]) for n in history["nodes"]]
    assert versions == [(target_id, "amazon.datazone.DatasetLineageNodeType")], (
        f"one event wrote the output dataset, but its history holds {versions!r}"
    )

    never = _refusal(
        lambda: dz.get_lineage_node(domainIdentifier=domain_id, identifier=f"{ns}/orders_never_written")
    )
    assert never == missing, f"a dataset in the same namespace that no event named read as {never!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
