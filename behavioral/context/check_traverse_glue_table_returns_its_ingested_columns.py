"""traverse-glue-table-returns-its-ingested-columns."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import quote

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'traverse-glue-table-returns-its-ingested-columns'
GROUP = 'graph-traversal'
SERVICES = ['context']

_INGEST_WAIT_S = 1200.0
_COLUMNS = {"order_ref": "string", "amount_cents": "bigint"}
_HAS_COLUMN = "AWS::CONTEXT::HAS_COLUMN"
_ID_RE = r"^[a-z0-9]+(-[a-z0-9]+)*$"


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


def _deadline(ctx, want_s: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(30.0, min(want_s, left - 120.0))


def _until(read, done, deadline: float, what: str):
    """Poll ``read()`` with backoff from 2 s until ``done(value)``; raise naming the last value."""
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _restore_discovery(glue, mode: str, deadline_s: float) -> None:
    """Put catalog discovery back to ``mode`` and wait until it reads so."""
    glue.put_catalog_discovery(Mode=mode)
    _until(lambda: glue.get_catalog_discovery()["Mode"], lambda m: m == mode,
           time.monotonic() + deadline_s, f"catalog discovery to read {mode}")


def _connection_exists(cx, conn_id: str) -> bool:
    try:
        cx.get_connection(connectionId=conn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _delete_role(iam, name: str, users: list) -> None:
    """Delete the role only once no connection that was handed it still exists."""
    left = [u for u, alive in users if alive()]
    assert not left, f"role kept: connections {left!r} still use it"
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


def _ingestion_role(ctx, iam, catalog_arn: str, users: list) -> str:
    name = ctx.unique_name("sim2real-behav-ctx-ingest-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "glue.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": [catalog_arn, f"{catalog_arn}/*"]},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name, users))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "context:IngestAgentContext",
                "Resource": "*",
                "Condition": {
                    "ArnLike": {"context:SourceArn": [catalog_arn, f"{catalog_arn}/*"]},
                    "StringEquals": {"aws:ResourceAccount": "${aws:PrincipalAccount}"},
                },
            },
            {"Effect": "Allow", "Action": "glue:SendMetadata", "Resource": catalog_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="ingest", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="ingest"), "NoSuchEntity"
    ))
    return arn


def _delete_agent_context(cx, ac_id: str, deadline_s: float) -> None:
    """Wait until the agent context accepts a delete, delete it, then wait until it is gone."""
    end = time.monotonic() + deadline_s
    try:
        _until(lambda: cx.get_agent_context(agentContextId=ac_id)["status"],
               lambda st: st not in ("CREATING", "UPDATING"), end,
               "the agent context to leave CREATING or UPDATING")
        cx.delete_agent_context(agentContextId=ac_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    delay = 2.0
    while True:
        try:
            cx.get_agent_context(agentContextId=ac_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("agent context still readable after its delete")
        time.sleep(delay)
        delay = min(delay * 2, 15.0)


def _delete_connection(cx, conn_id: str, deadline_s: float) -> None:
    """Delete, retrying ConflictException while the deleted agent context's data drains."""
    end = time.monotonic() + deadline_s
    delay = 2.0
    for attempt in range(10):
        try:
            cx.delete_connection(connectionId=conn_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "ConflictException" or attempt == 9 or time.monotonic() > end:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    while True:
        try:
            cx.get_connection(connectionId=conn_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("connection still readable after its delete")
        time.sleep(2.0)


def _ingested_ops(cx, ac_id: str, seen: dict) -> list:
    """Every operation of every published ingestion change set, read once per change set."""
    token = None
    while True:
        kw = {"nextToken": token} if token else {}
        page = cx.list_change_sets(
            agentContextId=ac_id, status="PUBLISHED", generatedBy="DATA_SOURCE_INGESTION", **kw
        )
        for cs in page["items"]:
            if cs["id"] in seen:
                continue
            ops, op_token = [], None
            while True:
                okw = {"nextToken": op_token} if op_token else {}
                resp = cx.list_change_set_operations(
                    agentContextId=ac_id, changeSetId=cs["id"], **okw
                )
                ops.extend(resp["items"])
                op_token = resp.get("nextToken")
                if not op_token:
                    break
            seen[cs["id"]] = ops
        token = page.get("nextToken")
        if not token:
            break
    return [op for ops in seen.values() for op in ops]


def _agent_context_status(cx, ac_id: str) -> str:
    """The agent context's status; a FAILED one fails the check at once."""
    status = cx.get_agent_context(agentContextId=ac_id)["status"]
    assert status != "FAILED", "the agent context settled FAILED, expected ACTIVE"
    return status


def _column_edges(ops: list, seed: str) -> list:
    """The ``to`` ends of every HAS_COLUMN edge put from ``seed``."""
    out = []
    for op in ops:
        put = op.get("put")
        if not put or "edgeId" not in put.get("entity", {}):
            continue
        edge = put["entity"]["edgeId"]
        kind = put["properties"].get("edgeType", {}).get("stringValue")
        if edge["from"] == seed and kind == _HAS_COLUMN:
            out.append(edge["to"])
    return out


def _traverse_columns(cx, ac_id: str, seed: str, want: list, deadline: float) -> dict:
    """Traverse HAS_COLUMN edges out of ``seed`` until the neighbours equal ``want``.

    The traversal is billed, so the poll is capped at two reads; the last one is returned.
    """
    delay = 2.0
    for read in range(2):
        resp = cx.traverse_agent_context(
            agentContextId=ac_id, nodeId=seed, maxResults=50,
            traversalStrategy={"edgeTypes": [_HAS_COLUMN], "direction": "OUTGOING", "maxDepth": 1},
        )
        got = sorted(i["nodeId"] for i in resp.get("items", []))
        if got == want or read == 1 or time.monotonic() + delay > deadline:
            return resp
        time.sleep(delay)
    raise AssertionError("unreachable: the second traversal read always returns")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Glue table's columns, once ingested into an agent context, are exactly the neighbours
    TraverseAgentContext returns from the table node over outgoing HAS_COLUMN edges at depth 1.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    cx = ctx.client("context")
    catalog_arn = f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog"

    prior = glue.get_catalog_discovery()["Mode"]
    if prior != "OPTED_IN":
        ctx.on_cleanup(lambda: _restore_discovery(glue, "OPTED_OUT", 120.0))
        glue.put_catalog_discovery(Mode="OPTED_IN")
        _until(lambda: glue.get_catalog_discovery()["Mode"], lambda m: m == "OPTED_IN",
               _deadline(ctx, 120.0), "catalog discovery to read OPTED_IN")

    role_users: list = []
    role_arn = _ingestion_role(ctx, iam, catalog_arn, role_users)

    db = ctx.unique_name("sim2real_behav_ctx_db_").lower().replace("-", "_")
    table = "orders"
    glue.create_database(
        DatabaseInput={"Name": db, "Description": "order ledger"}, Tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))

    conn = cx.create_connection(
        name=ctx.unique_name("sim2real-behav-ctx-conn-")[:63],
        dataSource={"type": "GLUE_DATA_CATALOG", "location": {"arn": catalog_arn}},
        scope={"selectors": [{"path": [
            {"level": "glueCatalog", "id": catalog_arn},
            {"level": "glueDatabase", "id": db},
        ]}]},
        ingestionConfig={"roleArn": role_arn},
        tags={"sim2real": CHECK},
    )
    conn_id = conn["id"]
    role_users.append((conn_id, lambda c=conn_id: _connection_exists(cx, c)))
    ctx.on_cleanup(lambda c=conn_id: _delete_connection(cx, c, 300.0))
    assert re.match(_ID_RE, conn_id), f"connection id {conn_id!r} is not an id"
    conn_arn_re = (
        rf"^arn:aws[a-z-]*:context:{ctx.region}:{ctx.account}:connection/{re.escape(conn_id)}$"
    )
    assert re.match(conn_arn_re, conn["arn"]), f"connection ARN {conn['arn']!r} does not name it"
    assert conn["status"] == "ACTIVE", f"CreateConnection returned status {conn['status']!r}"

    ac = cx.create_agent_context(
        name=ctx.unique_name("sim2real-behav-ctx-ac-")[:63],
        connectionMappings=[{
            "connectionId": conn_id,
            "ontologyMappings": [{"ontologyId": f"arn:aws:context:{ctx.region}::ontology/data"}],
            "pathSegments": [{"level": "glueDatabase", "id": db}],
        }],
        tags={"sim2real": CHECK},
    )
    ac_id = ac["id"]
    ctx.on_cleanup(lambda a=ac_id: _delete_agent_context(cx, a, 300.0))
    assert re.match(_ID_RE, ac_id), f"agent context id {ac_id!r} is not an id"
    _until(lambda: _agent_context_status(cx, ac_id), lambda st: st == "ACTIVE",
           _deadline(ctx, 600.0), "the agent context to read ACTIVE")

    glue.create_table(
        DatabaseName=db,
        TableInput={
            "Name": table,
            "Description": "one row per order",
            "TableType": "EXTERNAL_TABLE",
            "StorageDescriptor": {
                "Columns": [{"Name": n, "Type": t} for n, t in _COLUMNS.items()],
            },
        },
    )
    table_arn = f"arn:aws:glue:{ctx.region}:{ctx.account}:table/{db}/{table}"
    seed = "glueTable:" + quote(table_arn, safe="")

    seen: dict = {}
    ops = _until(
        lambda: _ingested_ops(cx, ac_id, seen),
        lambda o: len(_column_edges(o, seed)) == len(_COLUMNS),
        _deadline(ctx, _INGEST_WAIT_S),
        "ingested HAS_COLUMN edges from the table node",
    )
    ingested_targets = _column_edges(ops, seed)

    resp = _traverse_columns(
        cx, ac_id, seed, sorted(ingested_targets), _deadline(ctx, 120.0)
    )
    assert "authorizationRequired" not in resp, (
        f"traversal over a first-party Glue source asked for authorization: {resp!r}"
    )
    assert "nextToken" not in resp, f"two neighbours under maxResults=50 paged: {resp!r}"
    items = resp["items"]
    got_ids = sorted(i["nodeId"] for i in items)
    assert got_ids == sorted(ingested_targets), (
        f"traversal reached {got_ids!r}, ingestion wrote HAS_COLUMN edges to "
        f"{sorted(ingested_targets)!r}"
    )
    columns = {}
    for item in items:
        props = item["properties"]
        assert item["depth"] == 1, f"a direct neighbour reported depth {item['depth']!r}"
        edges = item["pathEdges"]
        assert len(edges) == 1, f"a depth-1 neighbour carried {len(edges)} path edges: {edges!r}"
        assert edges[0]["edgeId"] == {"from": seed, "to": item["nodeId"]}, (
            f"path edge {edges[0]['edgeId']!r} does not join the table node to {item['nodeId']!r}"
        )
        etype = edges[0]["properties"]["edgeType"]["stringValue"]
        assert etype == _HAS_COLUMN, f"path edge type {etype!r}, expected {_HAS_COLUMN!r}"
        kind = props["nodeType"]["stringValue"]
        assert kind == "AWS::CONTEXT::COLUMN", f"neighbour node type {kind!r}"
        parent = props["tableNodeId"]["stringValue"]
        assert parent == seed, f"column names table node {parent!r}, not the traversal seed"
        assert props["tableArn"]["stringValue"] == table_arn, (
            f"column carries table ARN {props['tableArn']['stringValue']!r}"
        )
        assert props["isPartitionKey"] == {"boolValue": False}, (
            f"a non-partition column reads isPartitionKey {props['isPartitionKey']!r}"
        )
        via = json.loads(props["aws:context:connection-arns"]["stringValue"])
        assert via == [conn["arn"]], f"column reached through connections {via!r}"
        columns[props["columnName"]["stringValue"]] = props["dataType"]["stringValue"]
    assert columns == _COLUMNS, f"traversed columns {columns!r}, the table declares {_COLUMNS!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
