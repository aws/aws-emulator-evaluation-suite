"""connection-update-moves-scope-and-renames."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connection-update-moves-scope-and-renames"
GROUP = "connections"
SERVICES = ["context", "glue", "iam"]

_ID = r"conn-[0-9a-f]{32}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _selector(catalog_arn: str, database: str) -> dict:
    return {"selectors": [{"path": [
        {"level": "glueCatalog", "id": catalog_arn},
        {"level": "glueDatabase", "id": database},
    ]}]}


def _scoped_databases(conn: dict) -> list:
    out = []
    for sel in conn.get("scope", {}).get("selectors", []):
        for seg in sel.get("path", []):
            if seg.get("level") == "glueDatabase":
                out.append(seg.get("id"))
    return out


def _settled(ctx, cx, conn_id: str) -> dict:
    """GetConnection once the connection leaves CREATING/UPDATING."""
    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        got = cx.get_connection(connectionId=conn_id)
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"connection still {got['status']!r} at the deadline")
        time.sleep(2)


def _delete_connection(ctx, cx, conn_id: str) -> None:
    try:
        cx.delete_connection(connectionId=conn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        try:
            cx.get_connection(connectionId=conn_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("connection still readable after its delete")
        time.sleep(2)


def _discovery_mode(ctx, glue, want: str) -> None:
    """Poll GetCatalogDiscovery until it reports ``want``; raise at the deadline."""
    deadline = time.monotonic() + _cap(ctx, 90.0)
    while True:
        mode = glue.get_catalog_discovery()["Mode"]
        if mode == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"catalog discovery is {mode!r}, not {want!r}, at the deadline")
        time.sleep(2)


def _ensure_catalog_discovery(ctx, glue) -> None:
    """Opt the Region in to Glue Catalog Discovery for the check; restore the prior mode after."""
    prior = glue.get_catalog_discovery().get("Mode") or "OPTED_OUT"
    if prior == "OPTED_IN":
        return

    def restore() -> None:
        glue.put_catalog_discovery(Mode=prior)
        _discovery_mode(ctx, glue, prior)

    ctx.on_cleanup(restore)
    glue.put_catalog_discovery(Mode="OPTED_IN")
    _discovery_mode(ctx, glue, "OPTED_IN")


def _create_with_role(ctx, cx, kwargs: dict) -> dict:
    """CreateConnection, retried while a just-created role is not yet passable."""
    for attempt in range(8):
        try:
            return cx.create_connection(**kwargs)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            msg = exc.response["Error"].get("Message", "")
            if attempt == 7 or code not in ("AccessDeniedException", "ValidationException") \
                    or "role" not in msg.lower():
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateConnection moves a Glue connection's scope to another database and renames it, as
    GetConnection then reads back; a scope naming a missing database is refused as not found and
    leaves the stored scope as it was.
    """
    cx = ctx.client("context")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    tag_value = CHECK

    # A Glue Data Catalog connection is refused unless the Region is opted in to discovery.
    _ensure_catalog_discovery(ctx, glue)

    db_a = ctx.unique_name("sim2real_behav_ctx_a_").lower().replace("-", "_")
    db_b = ctx.unique_name("sim2real_behav_ctx_b_").lower().replace("-", "_")
    missing_db = ctx.unique_name("sim2real_behav_ctx_none_").lower().replace("-", "_")
    for db in (db_a, db_b):
        glue.create_database(DatabaseInput={"Name": db, "Description": "connection scope"},
                             Tags={"sim2real": tag_value})
        ctx.on_cleanup(_teardown(lambda d=db: glue.delete_database(Name=d),
                                 "EntityNotFoundException"))

    role_name = ctx.unique_name("sim2real-behav-ctx-ingest-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": tag_value}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_arn = role["Arn"]
    partition = role_arn.split(":")[1]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}",
                        role_arn), f"role ARN {role_arn!r} is not this account's role"
    catalog_arn = f"arn:{partition}:glue:{ctx.region}:{ctx.account}:catalog"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "context:IngestAgentContext", "Resource": "*",
         "Condition": {"ArnLike": {"context:SourceArn": [catalog_arn, f"{catalog_arn}/*"]}}},
        {"Effect": "Allow", "Action": "glue:SendMetadata", "Resource": catalog_arn},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="ingest", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="ingest"), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-behav-ctx-conn-")[:63]
    created = _create_with_role(ctx, cx, {
        "name": name,
        "dataSource": {"type": "GLUE_DATA_CATALOG", "location": {"arn": catalog_arn}},
        "scope": _selector(catalog_arn, db_a),
        "ingestionConfig": {"roleArn": role_arn},
        "tags": {"sim2real": tag_value},
    })
    conn_id = created["id"]
    ctx.on_cleanup(lambda: _delete_connection(ctx, cx, conn_id))
    assert re.fullmatch(_ID, conn_id), f"connection id {conn_id!r} is not conn-<32 hex>"
    assert created["arn"] == f"arn:{partition}:context:{ctx.region}:{ctx.account}:connection/{conn_id}", (
        f"connection ARN {created['arn']!r} does not name connection {conn_id!r}")
    assert created["status"] in ("CREATING", "ACTIVE"), (
        f"a Glue connection was {created['status']!r} on create")
    assert _settled(ctx, cx, conn_id)["status"] == "ACTIVE", "the new connection did not settle ACTIVE"

    code, msg = _error(lambda: cx.update_connection(
        connectionId=conn_id, scope=_selector(catalog_arn, missing_db),
        ingestionConfig={"roleArn": role_arn}))
    assert (code, msg) == ("ResourceNotFoundException", f"Glue database {missing_db} not found."), (
        f"a scope naming a missing database gave {(code, msg)!r}")
    unchanged = _settled(ctx, cx, conn_id)
    assert _scoped_databases(unchanged) == [db_a], (
        f"after the refused update the scope names {_scoped_databases(unchanged)!r}, not [{db_a!r}]")

    renamed = ctx.unique_name("sim2real-behav-ctx-renamed-")[:63]
    updated = cx.update_connection(
        connectionId=conn_id, scope=_selector(catalog_arn, db_b),
        name=renamed, ingestionConfig={"roleArn": role_arn})
    assert updated["id"] == conn_id, f"update answered for {updated['id']!r}, not {conn_id!r}"
    assert updated["name"] == renamed, f"update answered with name {updated['name']!r}"

    got = _settled(ctx, cx, conn_id)
    assert got["status"] == "ACTIVE", f"the updated connection settled as {got['status']!r}"
    assert _scoped_databases(got) == [db_b], (
        f"GetConnection scope names {_scoped_databases(got)!r}, expected [{db_b!r}]")
    assert got["name"] == renamed, f"GetConnection name is {got['name']!r}, expected {renamed!r}"
    assert "syncSchedule" not in got, f"a Glue connection reads a syncSchedule {got['syncSchedule']!r}"
    assert got["ingestionConfig"] == {"roleArn": role_arn}, (
        f"ingestion role read back as {got['ingestionConfig']!r}")
    assert got["dataSource"] == {"type": "GLUE_DATA_CATALOG", "location": {"arn": catalog_arn}}, (
        f"data source read back as {got['dataSource']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
