"""cancel-task-before-it-runs-ends-cancelled."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'cancel-task-before-it-runs-ends-cancelled'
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
    database = ctx.unique_name("sim2real_behav_cx_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database, "Description": "sim2real orders"})
    ctx.on_cleanup(_undo(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "shipments",
        "StorageDescriptor": {"Columns": [
            {"Name": "carrier", "Type": "string"},
            {"Name": "weight_kg", "Type": "double"},
        ]},
    })

    role = ctx.unique_name("sim2real-behav-cx-ingest-")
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
        name=ctx.unique_name("sim2real-behav-cx-conn-"),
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
        name=ctx.unique_name("sim2real-behav-cx-ac-").lower(),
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


def _change_sets_named(cx, agent_context_id: str, task: dict) -> list[str]:
    """The change sets a task's outputs name, each read back by GetChangeSet as the task's own."""
    named = []
    for output in task.get("outputs", []):
        cs_id = _shaped_id(output["changeSet"]["changeSetId"], "task output changeSetId")
        cs = cx.get_change_set(agentContextId=agent_context_id, changeSetId=cs_id)
        assert cs["id"] == cs_id, f"GetChangeSet for {cs_id!r} answered change set {cs['id']!r}"
        assert cs["generatedBy"] == "IMPORT_VERIFIED_QUERIES_TASK", (
            f"change set {cs_id!r} generatedBy {cs.get('generatedBy')!r}"
        )
        named.append(cs_id)
    return named


def _all_tasks(cx, agent_context_id: str, **filters) -> list[dict]:
    items, token = [], None
    while True:
        page = cx.list_tasks(agentContextId=agent_context_id, maxResults=10,
                             **filters, **({"nextToken": token} if token else {}))
        items.extend(page["items"])
        token = page.get("nextToken")
        if not token:
            return items


_TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")


def _settle_tasks(cx, ctx, agent_context_id: str, task_ids: list[str]) -> None:
    """Teardown: every started task reaches a terminal state before its agent context is deleted."""
    for tid in task_ids:
        _poll(lambda t=tid: cx.get_task(agentContextId=agent_context_id, taskId=t)["status"],
              lambda s: s in _TERMINAL, f"task {tid} terminal", ctx, cap=180.0)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CancelTask on the newest of three tasks started back to back is accepted and ends it CANCELLED
    in GetTask and status-filtered ListTasks, a repeat cancel returns it unchanged, and its siblings
    still complete; a sibling that finished before its cancel is refused with ConflictException.
    """
    cx = ctx.client("context")
    agent_context_id, _, database = _agent_context(ctx, cx, ctx.client("glue"), ctx.client("iam"))

    started: dict[str, dict] = {}
    ctx.on_cleanup(lambda: _settle_tasks(cx, ctx, agent_context_id, list(started)))
    for column in ("carrier", "weight_kg", "carrier, weight_kg"):
        sql = f"-- Shipments by {column}\nSELECT {column}, count(*) FROM {database}.shipments GROUP BY {column};\n"
        task = cx.start_task(
            agentContextId=agent_context_id, clientToken=str(uuid.uuid4()),
            description="shipment count queries",
            inputConfiguration={"importVerifiedQueries": {"documents": [
                {"name": "shipment-counts.sql", "contentType": "SQL", "content": sql.encode()},
            ]}},
        )
        started[_shaped_id(task["id"], "StartTask id")] = task

    task_id, cancelled = None, None
    for tid in reversed(list(started)):
        try:
            cancelled = cx.cancel_task(agentContextId=agent_context_id, taskId=tid)
        except ClientError as exc:
            code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
            assert code == "ConflictException", f"CancelTask on a just-started task gave {code!r}"
            want = f"Task {tid} is COMPLETED and cannot be cancelled."
            assert message == want, f"CancelTask message {message!r}, expected {want!r}"
            continue
        task_id = tid
        break
    assert task_id is not None, "CancelTask refused all three just-started tasks; none was cancelled"
    first = started[task_id]

    assert cancelled["status"] in ("CANCELLING", "CANCELLED"), (
        f"CancelTask on a just-started task answered status {cancelled['status']!r}"
    )
    for key in ("id", "arn", "agentContextId", "type", "description", "createdAt"):
        assert cancelled[key] == first[key], (
            f"CancelTask {key} {cancelled[key]!r} differs from StartTask's {first[key]!r}"
        )
    assert cancelled["inputConfiguration"] == first["inputConfiguration"], (
        f"CancelTask input summary {cancelled['inputConfiguration']!r}, "
        f"StartTask's {first['inputConfiguration']!r}"
    )

    final = _poll(lambda: cx.get_task(agentContextId=agent_context_id, taskId=task_id),
                  lambda t: t["status"] == "CANCELLED", "task CANCELLED", ctx)
    _change_sets_named(cx, agent_context_id, final)

    repeat = cx.cancel_task(agentContextId=agent_context_id, taskId=task_id)
    assert repeat["status"] == "CANCELLED", f"a repeat CancelTask answered {repeat['status']!r}"
    assert repeat["updatedAt"] == final["updatedAt"], (
        f"a repeat CancelTask changed updatedAt from {final['updatedAt']!r} to {repeat['updatedAt']!r}"
    )

    for sibling in started:
        if sibling == task_id:
            continue
        status = _poll(lambda t=sibling: cx.get_task(agentContextId=agent_context_id, taskId=t)["status"],
                       lambda s: s in _TERMINAL, f"sibling task {sibling} terminal", ctx)
        assert status == "COMPLETED", f"a sibling of the cancelled task ended {status!r}"

    listed = [t["id"] for t in _all_tasks(cx, agent_context_id, status="CANCELLED")]
    assert listed == [task_id], f"ListTasks(status=CANCELLED) lists {listed!r}, expected the one task"
    pending = [t["id"] for t in _all_tasks(cx, agent_context_id, status="PENDING")]
    assert task_id not in pending, f"ListTasks(status=PENDING) still lists the cancelled task: {pending!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
