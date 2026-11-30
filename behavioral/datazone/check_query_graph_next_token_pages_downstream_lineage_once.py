"""query-graph-next-token-pages-downstream-lineage-once."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-graph-next-token-pages-downstream-lineage-once"
GROUP = "lineage"
SERVICES = ["datazone"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """QueryGraph at maxResults 1 pages the job and output nodes downstream of a posted lineage run,
    each once, with a nextToken on every page but the last.

    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_QueryGraph.html
    """
    iam = ctx.client("iam")
    dz = ctx.client("datazone")
    domain_id = _own_domain(ctx, iam, dz)

    namespace = ctx.unique_name("sim2real-ns-")
    job = "sim2real-transform"
    outputs = ["sim2real-out-a", "sim2real-out-b", "sim2real-out-c"]
    _post_run(ctx, dz, domain_id, namespace, job, ["sim2real-src"], outputs)
    want = [job, *outputs]
    root_id, whole = _await_graph(dz, domain_id, f"{namespace}/sim2real-src", want)

    pages, token = [], None
    for _ in range(8):
        kwargs = {"nextToken": token} if token else {}
        page = dz.query_graph(domainIdentifier=domain_id, match=_match(root_id), maxResults=1, **kwargs)
        pages.append(page)
        token = page.get("nextToken")
        if not token:
            break
    sizes = [len(p["items"]) for p in pages]
    assert sizes == [1, 1, 1, 1], f"expected four pages of one node, got sizes {sizes!r}"
    assert all(p.get("nextToken") for p in pages[:-1]), "a page before the last carried no nextToken"
    assert "nextToken" not in pages[-1], f"the last page still carried a nextToken: {pages[-1].get('nextToken')!r}"

    nodes = [i["lineageNode"] for p in pages for i in p["items"]]
    ids = [n["id"] for n in nodes]
    assert len(set(ids)) == len(ids), f"a node appeared on two pages: {[n['name'] for n in nodes]!r}"
    assert root_id not in ids, "the root node itself was returned as its own downstream node"
    assert set(ids) == {i["lineageNode"]["id"] for i in whole}, (
        f"paged nodes {sorted(n['name'] for n in nodes)!r} differ from the one-page result"
    )
    types = {n["name"]: n["typeName"] for n in nodes}
    expected = {job: "amazon.datazone.JobLineageNodeType"}
    expected.update({o: "amazon.datazone.DatasetLineageNodeType" for o in outputs})
    assert types == expected, f"expected node types {expected!r}, got {types!r}"


# ===== helpers =====
def _teardown(undo, *not_found):
    """A cleanup that runs ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_domain(dz, domain_id, budget_s=600.0):
    """Delete the domain and wait until ListDomains no longer shows it live, so its role outlives it."""
    dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    deadline = time.monotonic() + budget_s
    while True:
        status = None
        for page in dz.get_paginator("list_domains").paginate():
            for item in page["items"]:
                if item["id"] == domain_id:
                    status = item["status"]
        if status in (None, "DELETED"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still {status!r} after {budget_s}s of waiting for its delete")
        time.sleep(2)


def _own_domain(ctx, iam, dz):
    """A fresh domain whose execution role the check creates; returns the domain id."""
    role_name = ctx.unique_name("sim2real-dzrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "datazone.amazonaws.com"},
                "Action": ["sts:AssumeRole", "sts:TagSession"],
            }
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    domain_name = ctx.unique_name("sim2real-dzdom-")
    created = None
    for attempt in range(10):
        try:
            created = dz.create_domain(
                name=domain_name,
                description="sim2real",
                domainExecutionRole=role["Role"]["Arn"],
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A new role takes a few seconds before DataZone can assume it.
            if err["Code"] != "AccessDeniedException" or not err["Message"].startswith("Unable to assume role"):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    domain_id = created["id"]
    ctx.on_cleanup(_teardown(lambda: _remove_domain(dz, domain_id), "ResourceNotFoundException"))
    deadline = time.monotonic() + 300
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            return domain_id
        if status == "CREATION_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"domain did not become AVAILABLE; last status {status!r}")
        time.sleep(2)


def _while_role_propagates(call):
    """Run the domain's first write, retrying while DataZone cannot yet assume the new role."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "AccessDeniedException" or "sts:AssumeRole" not in err["Message"] or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _post_run(ctx, dz, domain_id, namespace, job, inputs, outputs):
    """Post one completed OpenLineage run of ``job`` reading ``inputs`` and writing ``outputs``."""
    event = {
        "eventType": "COMPLETE",
        "eventTime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "producer": "https://example.com/sim2real",
        # side-channel: the RunEvent schema id OpenLineage defines; DataZone refuses an event naming any other
        "schemaURL": "https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent",
        "run": {"runId": str(uuid.uuid4())},
        "job": {"namespace": namespace, "name": job},
        "inputs": [{"namespace": namespace, "name": n} for n in inputs],
        "outputs": [{"namespace": namespace, "name": n} for n in outputs],
    }
    body = json.dumps(event).encode()
    event_id = _while_role_propagates(lambda: dz.post_lineage_event(domainIdentifier=domain_id, event=body))["id"]
    ctx.on_cleanup(
        _teardown(
            lambda: dz.delete_lineage_event(domainIdentifier=domain_id, identifier=event_id),
            "ResourceNotFoundException",
        )
    )
    deadline = time.monotonic() + 180
    while True:
        status = dz.get_lineage_event(domainIdentifier=domain_id, identifier=event_id)["processingStatus"]
        if status == "SUCCESS":
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"the lineage event did not process; last status {status!r}")
        time.sleep(2)


def _match(root_id):
    """Every node reachable downstream of ``root_id`` within two hops."""
    return [
        {"entityPattern": {"entityType": "LINEAGE_NODE", "identifier": root_id}},
        {"relationPattern": {"relationType": "LINEAGE", "relationDirection": "OUT", "maxPathLength": 2}},
    ]


def _await_graph(dz, domain_id, root_source, want, budget_s=180.0):
    """Poll until the root node exists and QueryGraph reaches every name in ``want`` from it."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            root_id = dz.get_lineage_node(domainIdentifier=domain_id, identifier=root_source)["id"]
            page = dz.query_graph(domainIdentifier=domain_id, match=_match(root_id), maxResults=50)
            last = sorted(i["lineageNode"]["name"] for i in page["items"])
            if last == sorted(want) and "nextToken" not in page:
                return root_id, page["items"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            last = exc.response["Error"]["Code"]
        if time.monotonic() > deadline:
            raise AssertionError(f"QueryGraph never reached {sorted(want)!r} from the root; last saw {last!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
