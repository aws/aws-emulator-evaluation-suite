"""glue-catalog-connection-create-read-list-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "glue-catalog-connection-create-read-list-delete"
GROUP = "connections"
SERVICES = ["context"]

_TAG = {"sim2real": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, default: float = 600.0) -> float:
    left = ctx.time_left()
    return default if left is None else left


def _discovery_mode(glue) -> str:
    return glue.get_catalog_discovery()["Mode"]


def _settle_discovery(ctx, glue, want: str) -> None:
    """Poll GetCatalogDiscovery until it reports ``want``; raise when it never does."""
    deadline = time.monotonic() + max(10.0, min(120.0, _left(ctx) - 60.0))
    mode = None
    while time.monotonic() < deadline:
        mode = _discovery_mode(glue)
        if mode == want:
            return
        time.sleep(2)
    raise AssertionError(f"catalog discovery mode stayed {mode!r}, expected {want!r}")


def _opt_in_discovery(ctx, glue) -> None:
    """Opt the Region in to Glue Catalog Discovery, restoring the earlier mode at cleanup."""
    before = _discovery_mode(glue)
    if before == "OPTED_IN":
        return

    def restore() -> None:
        glue.put_catalog_discovery(Mode="OPTED_OUT")
        _settle_discovery(ctx, glue, "OPTED_OUT")

    ctx.on_cleanup(restore)
    glue.put_catalog_discovery(Mode="OPTED_IN")
    _settle_discovery(ctx, glue, "OPTED_IN")


def _ingestion_role(ctx, iam) -> str:
    """A role Glue may assume in this account to send catalog metadata."""
    name = ctx.unique_name("sim2real-behav-ctx-ing-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "glue.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected form: {arn!r}"
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "glue:SendMetadata",
            "Resource": f"arn:{arn.split(':')[1]}:glue:{ctx.region}:{ctx.account}:catalog",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="send-metadata", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="send-metadata"), "NoSuchEntity"))
    return arn


def _create_connection(ctx, cx, **kwargs):
    """CreateConnection, retried while the service may not yet pass a role IAM just created."""
    delay = 2.0
    for attempt in range(8):
        try:
            return cx.create_connection(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("CreateConnection was never attempted")


def _list_ids(cx) -> dict:
    found = {}
    token = None
    while True:
        page = cx.list_connections(**({"nextToken": token} if token else {}))
        for item in page["items"]:
            found[item["id"]] = item
        token = page.get("nextToken")
        if not token:
            return found


def _get_error(cx, conn_id):
    """The (code, message) GetConnection answers, raising if it succeeds."""
    try:
        got = cx.get_connection(connectionId=conn_id)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"GetConnection still found the deleted connection: status {got['status']!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Glue Data Catalog connection scoped to one database echoes its configuration, reads back
    and lists with the same id, and after DeleteConnection reads as not found and leaves the list.

    Reference: https://docs.aws.amazon.com/context/latest/APIReference/API_CreateConnection.html
    """
    cx = ctx.client("context")
    glue = ctx.client("glue")
    iam = ctx.client("iam")

    _opt_in_discovery(ctx, glue)
    role_arn = _ingestion_role(ctx, iam)
    partition = role_arn.split(":")[1]
    catalog_arn = f"arn:{partition}:glue:{ctx.region}:{ctx.account}:catalog"

    db = ctx.unique_name("sim2real_behav_ctx_db_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db, "Description": "orders"}, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))

    name = ctx.unique_name("sim2real-behav-ctx-conn-")
    data_source = {"type": "GLUE_DATA_CATALOG", "location": {"arn": catalog_arn}}
    scope = {"selectors": [{"path": [
        {"level": "glueCatalog", "id": catalog_arn},
        {"level": "glueDatabase", "id": db},
    ]}]}
    created = _create_connection(
        ctx, cx, name=name, dataSource=data_source, scope=scope,
        ingestionConfig={"roleArn": role_arn}, tags=_TAG,
    )
    conn_id = created["id"]
    ctx.on_cleanup(lambda cid=conn_id: cx.delete_connection(connectionId=cid))
    assert re.fullmatch(r"conn-[a-z0-9]+(-[a-z0-9]+)*", conn_id), f"connection id {conn_id!r}"
    assert created["arn"] == f"arn:{partition}:context:{ctx.region}:{ctx.account}:connection/{conn_id}", (
        f"connection ARN {created['arn']!r} does not name id {conn_id!r} in this account and Region"
    )
    assert created["name"] == name, f"name echoed as {created['name']!r}, sent {name!r}"
    assert created["dataSource"] == data_source, f"dataSource echoed as {created['dataSource']!r}"
    assert created["scope"] == scope, f"scope echoed as {created['scope']!r}"
    assert created["ingestionConfig"] == {"roleArn": role_arn}, (
        f"ingestionConfig echoed as {created['ingestionConfig']!r}"
    )
    assert created["status"] == "ACTIVE", f"a Glue Data Catalog connection was created {created['status']!r}"
    assert "syncSchedule" not in created, f"an event-driven connection carried {created.get('syncSchedule')!r}"
    assert created["updatedAt"] == created["createdAt"], (
        f"updatedAt {created['updatedAt']!r} differs from createdAt {created['createdAt']!r} before any update"
    )

    got = cx.get_connection(connectionId=conn_id)
    for key in ("id", "arn", "name", "dataSource", "scope", "ingestionConfig", "status", "createdAt"):
        assert got[key] == created[key], f"GetConnection {key} is {got[key]!r}, create returned {created[key]!r}"
    by_arn = cx.get_connection(connectionId=created["arn"])
    assert by_arn["id"] == conn_id, f"GetConnection by ARN returned id {by_arn['id']!r}"

    until = time.monotonic() + max(10.0, min(120.0, _left(ctx) - 60.0))
    while True:
        listed = _list_ids(cx)
        if conn_id in listed or time.monotonic() >= until:
            break
        time.sleep(2)
    assert conn_id in listed, f"ListConnections omits the new connection; {len(listed)} listed"
    summary = listed[conn_id]
    assert (summary.get("name"), summary.get("type"), summary.get("arn")) == (
        name, "GLUE_DATA_CATALOG", created["arn"]
    ), f"ListConnections summary is {summary!r}"

    cx.delete_connection(connectionId=conn_id)
    deadline = time.monotonic() + max(10.0, min(300.0, _left(ctx) - 60.0))
    while True:
        try:
            state = cx.get_connection(connectionId=conn_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                break
            raise
        assert state == "DELETING", f"a deleted connection read back as {state!r}"
        assert time.monotonic() < deadline, "the deleted connection never read as not found"
        time.sleep(2)

    code, message = _get_error(cx, conn_id)
    assert (code, message) == ("ResourceNotFoundException", f"Connection not found: {conn_id}"), (
        f"GetConnection on the deleted id answered {code!r}: {message!r}"
    )
    until = time.monotonic() + max(10.0, min(120.0, _left(ctx) - 60.0))
    while True:
        if conn_id not in _list_ids(cx):
            break
        assert time.monotonic() < until, "ListConnections still lists the deleted connection"
        time.sleep(2)
    cx.delete_connection(connectionId=conn_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
