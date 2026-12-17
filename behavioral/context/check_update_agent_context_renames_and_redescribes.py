"""update-agent-context-renames-and-redescribes."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-agent-context-renames-and-redescribes'
GROUP = 'agent-context-lifecycle'
SERVICES = ['context']

_ID = r"[a-z0-9]+(-[a-z0-9]+)*"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; any failure but the resource's own not-found code raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, wanted: float, margin: float = 60.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(10.0, min(wanted, left - margin))


def _until(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; on timeout raise with the last value read."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _opt_in_discovery(ctx, glue) -> None:
    """Glue catalog discovery must be OPTED_IN for a catalog connection; restore the prior mode."""
    prior = glue.get_catalog_discovery()["Mode"]
    if prior == "OPTED_IN":
        return

    def restore() -> None:
        glue.put_catalog_discovery(Mode=prior)
        _until(lambda: glue.get_catalog_discovery()["Mode"], lambda m: m == prior,
               budget_s=_budget(ctx, 120.0, 10.0), what=f"catalog discovery restored to {prior}")

    ctx.on_cleanup(restore)
    glue.put_catalog_discovery(Mode="OPTED_IN")
    _until(lambda: glue.get_catalog_discovery()["Mode"], lambda m: m == "OPTED_IN",
           budget_s=_budget(ctx, 120.0), what="catalog discovery OPTED_IN")


def _ingestion_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-ctxupd-ing-")
    catalog = f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                      "ArnLike": {"aws:SourceArn": [catalog, f"{catalog}/*"]}},
    }]}
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "context:IngestAgentContext", "Resource": "*",
         "Condition": {"ArnLike": {"context:SourceArn": [catalog, f"{catalog}/*"]},
                       "StringEquals": {"aws:ResourceAccount": "${aws:PrincipalAccount}"}}},
        {"Effect": "Allow", "Action": "glue:SendMetadata", "Resource": catalog},
    ]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="send-metadata", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="send-metadata"), "NoSuchEntity"))
    return arn


def _agent_context_status(cx, ac_id: str):
    try:
        return cx.get_agent_context(agentContextId=ac_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateAgentContext renames an agent context and replaces its description, keeping its id,
    ARN and connection mappings; GetAgentContext and ListAgentContexts then show the new name.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    cx = ctx.client("context")

    _opt_in_discovery(ctx, glue)
    role_arn = _ingestion_role(ctx, iam)

    database = ctx.unique_name("sim2real_behav_ctxupd_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database, "Description": "Warehouse stock levels"},
                         Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))

    catalog = f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog"
    conn = cx.create_connection(
        name=ctx.unique_name("sim2real-behav-ctxupd-conn-"),
        dataSource={"type": "GLUE_DATA_CATALOG", "location": {"arn": catalog}},
        scope={"selectors": [{"path": [{"level": "glueCatalog", "id": catalog},
                                       {"level": "glueDatabase", "id": database}]}]},
        ingestionConfig={"roleArn": role_arn},
        tags={"sim2real": CHECK},
    )
    conn_id = conn["id"]
    ctx.on_cleanup(lambda: cx.delete_connection(connectionId=conn_id))
    assert re.fullmatch(_ID, conn_id), f"connection id {conn_id!r} is off its pattern"
    assert conn["status"] == "ACTIVE", f"a catalog connection answered status {conn['status']!r}"

    first_name = ctx.unique_name("sim2real-behav-ctxupd-a-")
    created = cx.create_agent_context(
        name=first_name,
        description="Stock levels per warehouse bin",
        connectionMappings=[{
            "connectionId": conn_id,
            "ontologyMappings": [{"ontologyId": f"arn:aws:context:{ctx.region}::ontology/data"}],
        }],
        tags={"sim2real": CHECK},
    )
    ac_id = created["id"]

    def drop_agent_context() -> None:
        _teardown(lambda: cx.delete_agent_context(agentContextId=ac_id),
                  "ResourceNotFoundException")()
        _until(lambda: _agent_context_status(cx, ac_id), lambda s: s is None,
               budget_s=_budget(ctx, 600.0, 5.0), what="agent context gone")

    ctx.on_cleanup(drop_agent_context)
    assert re.fullmatch(_ID, ac_id), f"agent context id {ac_id!r} is off its pattern"
    ac_arn = f"arn:aws:context:{ctx.region}:{ctx.account}:agent-context/{ac_id}"
    assert created["arn"] == ac_arn, f"CreateAgentContext arn {created['arn']!r}, want {ac_arn!r}"

    before = _until(lambda: cx.get_agent_context(agentContextId=ac_id),
                    lambda g: g["status"] in ("ACTIVE", "FAILED"),
                    budget_s=_budget(ctx, 900.0), what="agent context ACTIVE")
    assert before["status"] == "ACTIVE", f"agent context settled as {before['status']!r}"
    mapped = [m["connectionId"] for m in before["connectionMappings"]]
    conn_arn = f"arn:aws:context:{ctx.region}:{ctx.account}:connection/{conn_id}"
    assert mapped == [conn_arn], f"connection mappings read {mapped!r}, want [{conn_arn!r}]"

    second_name = ctx.unique_name("sim2real-behav-ctxupd-b-")
    updated = cx.update_agent_context(
        agentContextId=ac_id, name=second_name, description="Stock levels and reorder points",
    )
    assert (updated["id"], updated["arn"]) == (ac_id, ac_arn), (
        f"UpdateAgentContext answered id {updated['id']!r} arn {updated['arn']!r}"
    )
    assert updated["name"] == second_name, f"UpdateAgentContext name {updated['name']!r}"
    assert updated["description"] == "Stock levels and reorder points", (
        f"UpdateAgentContext description {updated.get('description')!r}"
    )
    echoed = [m["connectionId"] for m in updated["connectionMappings"]]
    assert echoed == [conn_arn], f"an update omitting the mappings changed them to {echoed!r}"

    after = _until(lambda: cx.get_agent_context(agentContextId=ac_id),
                   lambda g: g["status"] in ("ACTIVE", "FAILED") and g["name"] == second_name,
                   budget_s=_budget(ctx, 600.0), what="renamed agent context ACTIVE")
    assert after["status"] == "ACTIVE", f"renamed agent context settled as {after['status']!r}"
    assert after["description"] == "Stock levels and reorder points", (
        f"GetAgentContext description {after.get('description')!r} after the update"
    )
    assert after["createdAt"] == before["createdAt"], (
        f"createdAt moved from {before['createdAt']!r} to {after['createdAt']!r} on an update"
    )
    assert after["updatedAt"] >= before["updatedAt"], (
        f"updatedAt went back from {before['updatedAt']!r} to {after['updatedAt']!r}"
    )
    kept = [m["connectionId"] for m in after["connectionMappings"]]
    assert kept == [conn_arn], f"GetAgentContext mappings {kept!r} after the update"

    def listed_names():
        names, token = {}, None
        while True:
            page = cx.list_agent_contexts(**({"nextToken": token} if token else {}))
            names.update({i["id"]: i["name"] for i in page["items"]})
            token = page.get("nextToken")
            if not token:
                return names

    names = _until(listed_names, lambda n: n.get(ac_id) == second_name,
                   budget_s=_budget(ctx, 120.0), what="ListAgentContexts showing the new name")
    assert first_name not in names.values(), f"the old name {first_name!r} still lists"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
