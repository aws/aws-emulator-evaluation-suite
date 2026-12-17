"""published-change-set-refuses-update."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'published-change-set-refuses-update'
GROUP = 'change-sets'
SERVICES = ['context']

def _shaped(value: str, pattern: str, what: str) -> str:
    """``value`` when it has the documented id form; a malformed id fails the check."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} id {value!r}"
    return value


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


def _ingestion_trust(ctx) -> str:
    catalog = f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "glue.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": [catalog, f"{catalog}/*"]},
            },
        }],
    })


def _ingestion_policy(ctx) -> str:
    catalog = f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "context:IngestAgentContext", "Resource": "*",
             "Condition": {"ArnLike": {"context:SourceArn": [catalog, f"{catalog}/*"]}}},
            {"Effect": "Allow", "Action": "glue:SendMetadata", "Resource": catalog},
        ],
    })


def _delete_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName="ingest")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _set_discovery(ctx, glue, mode: str) -> None:
    """Put the account's Glue Catalog Discovery mode and wait until a read reports it."""
    glue.put_catalog_discovery(Mode=mode)
    _poll(ctx, glue.get_catalog_discovery, lambda r: r.get("Mode") == mode,
          f"catalog discovery change to {mode}", 120.0)


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _poll(ctx, read, done, what: str, wanted: float = 300.0):
    """Re-read until ``done(result)``; fail naming the last answer when the cap runs out."""
    deadline = time.monotonic() + _cap(ctx, wanted)
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last answer {result!r}")
        time.sleep(2)


def _delete_agent_context(ctx, ctxsvc, agent_context_id: str) -> None:
    try:
        ctxsvc.delete_agent_context(agentContextId=agent_context_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _cap(ctx, 240.0)
    while True:
        try:
            ctxsvc.get_agent_context(agentContextId=agent_context_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("agent context still readable after its delete")
        time.sleep(2)


def _error(fn) -> tuple[str, str]:
    """The code and message ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _ops(ctxsvc, agent_context_id: str, change_set_id: str) -> list:
    items: list = []
    kwargs = {"agentContextId": agent_context_id, "changeSetId": change_set_id}
    while True:
        page = ctxsvc.list_change_set_operations(**kwargs)
        items.extend(page["items"])
        if not page.get("nextToken"):
            return items
        kwargs["nextToken"] = page["nextToken"]


def _concept(concept_id: str, name: str) -> dict:
    return {"put": {"properties": {
        "nodeType": {"stringValue": "AWS::CONTEXT::CONCEPT"},
        "conceptId": {"stringValue": concept_id},
        "canonicalName": {"stringValue": name},
    }}}


def _broader(narrow: str, broad: str) -> dict:
    return {"put": {
        "entity": {"edgeId": {"from": f"concept:{narrow}", "to": f"concept:{broad}"}},
        "properties": {"edgeType": {"stringValue": "AWS::CONTEXT::BROADER"}},
    }}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With no curation policy, a change set is applied: it settles PUBLISHED, lists under PUBLISHED
    and not PENDING, and UpdateChangeSet refuses to edit it.

    Reference: https://docs.aws.amazon.com/context/latest/APIReference/API_ChangeSetSummary.html
    """
    ctxsvc = ctx.client("context")
    iam = ctx.client("iam")
    glue = ctx.client("glue")
    role_name = ctx.unique_name("sim2real-behav-ingest-")
    database = ctx.unique_name("sim2real_behav_db_")
    connection_name = ctx.unique_name("sim2real-behav-conn-")
    context_name = ctx.unique_name("sim2real-behav-ctx-")
    catalog = f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog"

    # A Glue Data Catalog connection is refused while the account is not opted in to discovery.
    if glue.get_catalog_discovery().get("Mode") != "OPTED_IN":
        ctx.on_cleanup(lambda: _set_discovery(ctx, glue, "OPTED_OUT"))
        _set_discovery(ctx, glue, "OPTED_IN")

    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_ingestion_trust(ctx),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(lambda: _delete_role(iam, role_name))
    iam.put_role_policy(RoleName=role_name, PolicyName="ingest",
                        PolicyDocument=_ingestion_policy(ctx))

    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))

    connection_id = ctxsvc.create_connection(
        name=connection_name,
        dataSource={"type": "GLUE_DATA_CATALOG", "location": {"arn": catalog}},
        scope={"selectors": [{"path": [{"level": "glueCatalog", "id": catalog},
                                       {"level": "glueDatabase", "id": database}]}]},
        ingestionConfig={"roleArn": role["Arn"]},
        tags={"sim2real": CHECK},
    )["id"]
    _shaped(connection_id, r"conn-[a-z0-9]{32}", "CreateConnection")
    ctx.on_cleanup(_teardown(
        lambda: ctxsvc.delete_connection(connectionId=connection_id),
        "ResourceNotFoundException",
    ))

    agent_context_id = ctxsvc.create_agent_context(
        name=context_name,
        connectionMappings=[{
            "connectionId": connection_id,
            "ontologyMappings": [{"ontologyId": f"arn:aws:context:{ctx.region}::ontology/data"}],
            "pathSegments": [{"level": "glueDatabase", "id": database}],
        }],
        tags={"sim2real": CHECK},
    )["id"]
    _shaped(agent_context_id, r"ac-[a-z0-9]{32}", "CreateAgentContext")
    ctx.on_cleanup(lambda: _delete_agent_context(ctx, ctxsvc, agent_context_id))
    ready = _poll(
        ctx,
        lambda: ctxsvc.get_agent_context(agentContextId=agent_context_id),
        lambda r: r["status"] != "CREATING",
        "agent context creation",
    )
    assert ready["status"] == "ACTIVE", f"agent context settled as {ready['status']!r}"

    operations = [
        _concept("churn", "Churn"),
        _concept("churn-rate", "Churn rate"),
        _broader("churn-rate", "churn"),
    ]
    change = ctxsvc.create_change_set(agentContextId=agent_context_id, operations=operations)
    change_set_id = _shaped(change["id"], r"cs-[a-z0-9]{32}", "CreateChangeSet")
    settled = _poll(
        ctx,
        lambda: ctxsvc.get_change_set(agentContextId=agent_context_id, changeSetId=change_set_id),
        lambda r: r["status"] not in ("DRAFT", "AUTHORIZED"),
        "change set application",
    )
    assert (settled["status"], settled["generatedBy"]) == ("PUBLISHED", "DIRECT_MODIFICATION"), (
        f"an unheld change set settled as {settled!r}"
    )
    version = settled["changeSetVersion"]

    applied = ctxsvc.list_change_sets(agentContextId=agent_context_id, status="PUBLISHED")["items"]
    assert change_set_id in [c["id"] for c in applied], f"PUBLISHED change sets {applied!r}"
    pending = ctxsvc.list_change_sets(agentContextId=agent_context_id, status="PENDING")["items"]
    assert pending == [], f"PENDING change sets of an agent context with no policy {pending!r}"

    listed = _ops(ctxsvc, agent_context_id, change_set_id)
    edges = [op for op in listed if "edgeId" in op["put"].get("entity", {})]
    assert len(listed) == 3 and len(edges) == 1, f"the published change set lists {listed!r}"
    code, msg = _error(lambda: ctxsvc.update_change_set(
        agentContextId=agent_context_id, changeSetId=change_set_id,
        changeSetVersion=version, operationsToRemove=edges,
    ))
    assert (code, msg) == (
        "ConflictException",
        f"ChangeSet {change_set_id} is PUBLISHED and can no longer be edited.",
    ), f"editing a published change set gave {code!r}: {msg!r}"
    assert _ops(ctxsvc, agent_context_id, change_set_id) == listed, (
        "the refused edit changed the published change set's operations"
    )
    after = ctxsvc.get_change_set(agentContextId=agent_context_id, changeSetId=change_set_id)
    assert (after["status"], after["changeSetVersion"]) == ("PUBLISHED", version), (
        f"after the refused edit GetChangeSet returned {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
