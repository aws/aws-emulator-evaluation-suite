"""verified-queries-task-completes-with-published-change-set."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'verified-queries-task-completes-with-published-change-set'
GROUP = 'tasks'
SERVICES = ['context']

_ID = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")


def _poll(read, done, what: str, ctx, cap: float = 240.0):
    """Re-read until ``done(value)``; the deadline stays inside the check's remaining time."""
    left = ctx.time_left()
    budget = cap if left is None else max(10.0, min(cap, left - 60.0))
    deadline = time.monotonic() + budget
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _shaped_id(value, what: str) -> str:
    """An id in the model's form: hyphen-joined lowercase alphanumeric runs, 1 to 64 characters."""
    assert isinstance(value, str) and len(value) <= 64 and _ID.fullmatch(value), (
        f"{what} {value!r} is not an id of the model's form"
    )
    return value


def _undo(fn, *gone: str):
    """A teardown whose only tolerated errors are the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _discovery_opted_in(ctx, glue) -> None:
    """Glue sends catalog metadata to a connection only while discovery is OPTED_IN; cleanup puts
    back the mode read here, OPTED_OUT when none was set."""
    before = glue.get_catalog_discovery().get("Mode")
    if before == "OPTED_IN":
        return
    restore_to = before or "OPTED_OUT"

    def restore() -> None:
        glue.put_catalog_discovery(Mode=restore_to)
        _poll(lambda: glue.get_catalog_discovery().get("Mode"), lambda m: m == restore_to,
              f"catalog discovery back to {restore_to}", ctx, cap=120.0)

    ctx.on_cleanup(restore)
    glue.put_catalog_discovery(Mode="OPTED_IN")
    _poll(lambda: glue.get_catalog_discovery()["Mode"], lambda m: m == "OPTED_IN",
          "catalog discovery OPTED_IN", ctx, cap=120.0)


def _delete_connection(cx, connection_id: str) -> None:
    """A connection still referenced by a deleting agent context answers ConflictException."""
    for attempt in range(8):
        try:
            cx.delete_connection(connectionId=connection_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 16))


def _delete_agent_context(cx, ctx, agent_context_id: str) -> None:
    cx.delete_agent_context(agentContextId=agent_context_id)

    def read():
        try:
            return cx.get_agent_context(agentContextId=agent_context_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    _poll(read, lambda s: s is None, "agent context deleted", ctx, cap=180.0)


def _agent_context(ctx, cx, glue, iam) -> tuple[str, str, str]:
    """An ACTIVE agent context over a connection to this check's own Glue database: id, ARN, database."""
    _discovery_opted_in(ctx, glue)
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    catalog = f"arn:{partition}:glue:{ctx.region}:{ctx.account}:catalog"
    arn_head = rf"arn:{re.escape(partition)}:context:{re.escape(ctx.region)}:{ctx.account}"
    database = ctx.unique_name("sim2real_behav_vq_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database, "Description": "sim2real orders"})
    ctx.on_cleanup(_undo(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "shipments",
        "StorageDescriptor": {"Columns": [
            {"Name": "carrier", "Type": "string"},
            {"Name": "weight_kg", "Type": "double"},
        ]},
    })

    role = ctx.unique_name("sim2real-behav-vq-ingest-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "context:IngestAgentContext", "Resource": "*",
         "Condition": {"ArnLike": {"context:SourceArn": [catalog, f"{catalog}/*"]}}},
        {"Effect": "Allow", "Action": "glue:SendMetadata", "Resource": catalog},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="send-metadata", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="send-metadata"),
                         "NoSuchEntity"))

    connection = cx.create_connection(
        name=ctx.unique_name("sim2real-behav-vq-conn-"),
        dataSource={"type": "GLUE_DATA_CATALOG", "location": {"arn": catalog}},
        scope={"selectors": [{"path": [
            {"level": "glueCatalog", "id": catalog},
            {"level": "glueDatabase", "id": database},
        ]}]},
        ingestionConfig={"roleArn": role_arn},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda cid=connection["id"]: _delete_connection(cx, cid))
    connection_id = _shaped_id(connection["id"], "CreateConnection id")
    assert re.fullmatch(rf"{arn_head}:connection/{connection_id}", connection["arn"]), (
        f"CreateConnection arn {connection['arn']!r} does not name connection {connection_id!r}"
    )

    created = cx.create_agent_context(
        name=ctx.unique_name("sim2real-behav-vq-ac-").lower(),
        connectionMappings=[{
            "connectionId": connection_id,
            "ontologyMappings": [{"ontologyId": f"arn:{partition}:context:{ctx.region}::ontology/data"}],
            "pathSegments": [{"level": "glueDatabase", "id": database}],
        }],
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_undo(lambda aid=created["id"]: _delete_agent_context(cx, ctx, aid),
                         "ResourceNotFoundException"))
    agent_context_id = _shaped_id(created["id"], "CreateAgentContext id")
    agent_context_arn = created["arn"]
    assert re.fullmatch(rf"{arn_head}:agent-context/{agent_context_id}", agent_context_arn), (
        f"CreateAgentContext arn {agent_context_arn!r} does not name agent context {agent_context_id!r}"
    )
    _poll(lambda: cx.get_agent_context(agentContextId=agent_context_id)["status"],
          lambda s: s == "ACTIVE", "agent context ACTIVE", ctx)
    return agent_context_id, agent_context_arn, database


def _all_tasks(cx, agent_context_id: str, **filters) -> list[dict]:
    items, token = [], None
    while True:
        page = cx.list_tasks(agentContextId=agent_context_id, maxResults=10,
                             **filters, **({"nextToken": token} if token else {}))
        items.extend(page["items"])
        token = page.get("nextToken")
        if not token:
            return items


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An IMPORT_VERIFIED_QUERIES task started from an inline SQL document ends COMPLETED, its
    outputs name the published change sets its statistics count, and ListTasks lists it by type.
    """
    cx = ctx.client("context")
    agent_context_id, agent_context_arn, database = _agent_context(ctx, cx, ctx.client("glue"), ctx.client("iam"))

    sql = (f"-- Heaviest shipment per carrier\n"
           f"SELECT carrier, max(weight_kg) FROM {database}.shipments GROUP BY carrier;\n").encode()
    token = str(uuid.uuid4())
    request = {
        "agentContextId": agent_context_id,
        "clientToken": token,
        "description": "carrier weight queries",
        "inputConfiguration": {"importVerifiedQueries": {"documents": [
            {"name": "carrier-weights.sql", "contentType": "SQL", "content": sql},
        ]}},
    }
    started = cx.start_task(**request)
    task_id = _shaped_id(started["id"], "StartTask id")
    want_arn = f"{agent_context_arn}/task/{task_id}"
    assert started["arn"] == want_arn, f"StartTask arn {started['arn']!r}, expected {want_arn!r}"
    assert started["agentContextId"] == agent_context_id, (
        f"StartTask agentContextId {started['agentContextId']!r}, expected {agent_context_id!r}"
    )
    assert started["type"] == "IMPORT_VERIFIED_QUERIES", f"StartTask type {started['type']!r}"
    assert started["status"] in ("PENDING", "IN_PROGRESS", "COMPLETED"), (
        f"StartTask status {started['status']!r} is not a state a started task can be in"
    )
    want_docs = [{"name": "carrier-weights.sql", "sizeBytes": len(sql), "contentType": "SQL"}]
    got_docs = started["inputConfiguration"]["importVerifiedQueries"]["documents"]
    assert got_docs == want_docs, f"StartTask input summary {got_docs!r}, expected {want_docs!r}"

    again = cx.start_task(**request)
    assert again["id"] == task_id, (
        f"a StartTask retried with the same clientToken started {again['id']!r}, not {task_id!r}"
    )

    done = _poll(lambda: cx.get_task(agentContextId=agent_context_id, taskId=task_id),
                 lambda t: t["status"] == "COMPLETED", "task COMPLETED", ctx)
    assert done["description"] == "carrier weight queries", f"description {done['description']!r}"
    assert done["inputConfiguration"]["importVerifiedQueries"]["documents"] == want_docs, (
        f"GetTask input summary {done['inputConfiguration']!r}, expected documents {want_docs!r}"
    )
    change_sets = [_shaped_id(o["changeSet"]["changeSetId"], "task output changeSetId")
                   for o in done.get("outputs", [])]
    assert change_sets, f"a COMPLETED import lists no change set in outputs: {done!r}"
    created = done["statistics"]["numberOfChangeSetsCreated"]
    assert created == len(change_sets), (
        f"statistics count {created} change sets created but outputs name {change_sets!r}"
    )
    for cs_id in change_sets:
        cs = cx.get_change_set(agentContextId=agent_context_id, changeSetId=cs_id)
        assert cs["id"] == cs_id, f"GetChangeSet for {cs_id!r} answered change set {cs['id']!r}"
        assert cs["generatedBy"] == "IMPORT_VERIFIED_QUERIES_TASK", (
            f"change set {cs_id!r} generatedBy {cs.get('generatedBy')!r}"
        )
        assert cs["agentContextId"] == agent_context_id, (
            f"change set {cs_id!r} belongs to {cs['agentContextId']!r}, not {agent_context_id!r}"
        )

    by_type = {t["id"]: t for t in _all_tasks(cx, agent_context_id, type="IMPORT_VERIFIED_QUERIES")}
    assert task_id in by_type, f"ListTasks(type=IMPORT_VERIFIED_QUERIES) omits the task: {sorted(by_type)!r}"
    assert by_type[task_id]["status"] == "COMPLETED", (
        f"ListTasks shows the task {by_type[task_id]['status']!r}, GetTask showed 'COMPLETED'"
    )
    assert len(by_type) == 1, f"one task was started, ListTasks lists {sorted(by_type)!r}"
    other = [t["id"] for t in _all_tasks(cx, agent_context_id, type="IMPORT_DATA_DICTIONARY")]
    assert other == [], f"ListTasks(type=IMPORT_DATA_DICTIONARY) lists {other!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
