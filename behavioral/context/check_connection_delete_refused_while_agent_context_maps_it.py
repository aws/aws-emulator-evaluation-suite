"""connection-delete-refused-while-agent-context-maps-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'connection-delete-refused-while-agent-context-maps-it'
GROUP = 'connections'
SERVICES = ['context', 'glue', 'iam']

_CONN_ID = re.compile(r"^conn-[a-z0-9]+(-[a-z0-9]+)*$")
_BUDGET_S = 900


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


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _cap(ctx, margin: float) -> float:
    """Seconds a wait may take: the check's budget, less ``margin`` for what follows."""
    left = ctx.time_left()
    return _BUDGET_S if left is None else max(30.0, min(_BUDGET_S, left - margin))


def _poll(ctx, read, done, what: str, margin: float):
    """Call ``read()`` until ``done(result)``, backing off from 2 s; raise naming ``what``."""
    deadline = time.monotonic() + _cap(ctx, margin)
    delay = 2.0
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never happened; last read {got!r}")
        time.sleep(delay)
        delay = min(delay * 2, 15.0)


def _discovery_mode(glue) -> str:
    return glue.get_catalog_discovery().get("Mode") or "OPTED_OUT"


def _set_discovery(ctx, glue, mode: str) -> None:
    """Put the catalog discovery mode and poll until the read reports it with no error."""
    glue.put_catalog_discovery(Mode=mode)
    _poll(ctx, glue.get_catalog_discovery,
          lambda got: (got.get("Mode") or "OPTED_OUT") == mode and not got.get("Errors"),
          f"catalog discovery settling on {mode}", 60)


def _status(ac, agent_id: str) -> str:
    try:
        return ac.get_agent_context(agentContextId=agent_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _delete_agent_context(ctx, ac, agent_id: str) -> None:
    """Wait out a create or update, delete, then poll until the agent context is not found."""
    state = _poll(ctx, lambda: _status(ac, agent_id),
                  lambda st: st not in ("CREATING", "UPDATING"), "agent context settling", 60)
    if state not in ("GONE", "DELETING"):
        try:
            ac.delete_agent_context(agentContextId=agent_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _poll(ctx, lambda: _status(ac, agent_id), lambda st: st == "GONE",
          "agent context deletion", 60)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteConnection on a connection an ACTIVE agent context maps is refused with
    ConflictException and leaves the connection readable; once the agent context is deleted the
    same DeleteConnection succeeds and the connection is no longer found.
    """
    ac = ctx.client("context")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    region, account = ctx.region, ctx.account
    catalog = f"arn:aws:glue:{region}:{account}:catalog"

    previous = _discovery_mode(glue)
    if previous != "OPTED_IN":
        ctx.on_cleanup(lambda: _set_discovery(ctx, glue, previous))
        _set_discovery(ctx, glue, "OPTED_IN")

    role = ctx.unique_name("sim2real-behav-ctxdel-ingest-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "glue.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": account},
                "ArnLike": {"aws:SourceArn": [catalog, f"{catalog}/*"]},
            },
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{account}:role/{role}", f"role ARN {role_arn!r}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "context:IngestAgentContext", "Resource": "*",
             "Condition": {"ArnLike": {"context:SourceArn": [catalog, f"{catalog}/*"]}}},
            {"Effect": "Allow", "Action": "glue:SendMetadata", "Resource": catalog},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="ingest", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="ingest"), "NoSuchEntity"))

    db = ctx.unique_name("sim2real_behav_ctxdel_db_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))

    conn = None
    for attempt in range(6):
        try:
            conn = ac.create_connection(
                name=ctx.unique_name("sim2real-behav-ctxdel-conn-"),
                dataSource={"type": "GLUE_DATA_CATALOG", "location": {"arn": catalog}},
                scope={"selectors": [{"path": [
                    {"level": "glueCatalog", "id": catalog},
                    {"level": "glueDatabase", "id": db},
                ]}]},
                ingestionConfig={"roleArn": role_arn},
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            opted_out = "not opted in to AWS Glue Catalog Discovery" in exc.response["Error"].get(
                "Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or not opted_out or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    conn_id = conn["id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_connection(connectionId=conn_id), "ResourceNotFoundException"))
    assert _CONN_ID.match(conn_id), f"connection id {conn_id!r} is not conn-<id>"
    assert conn["status"] == "ACTIVE", f"a Glue connection answered {conn['status']!r}"

    conn_arn = conn["arn"]
    assert conn_arn == f"arn:aws:context:{region}:{account}:connection/{conn_id}", (
        f"connection ARN {conn_arn!r} does not name {conn_id!r} in this account and Region"
    )

    created = ac.create_agent_context(
        name=ctx.unique_name("sim2real-behav-ctxdel-ac-"),
        connectionMappings=[{
            "connectionId": conn_id,
            "ontologyMappings": [{"ontologyId": f"arn:aws:context:{region}::ontology/data"}],
            "pathSegments": [{"level": "glueDatabase", "id": db}],
        }],
        tags={"sim2real": CHECK},
    )
    agent_id = created["id"]
    ctx.on_cleanup(lambda: _delete_agent_context(ctx, ac, agent_id))
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", agent_id), f"agent context id {agent_id!r}"
    state = _poll(ctx, lambda: _status(ac, agent_id),
                  lambda st: st in ("ACTIVE", "FAILED"), "agent context ACTIVE", 300)
    assert state == "ACTIVE", f"agent context ended {state!r}"

    code, msg = _error(lambda: ac.delete_connection(connectionId=conn_id))
    assert code == "ConflictException", f"deleting a mapped connection answered {code!r}: {msg!r}"
    assert msg == (
        f"Connection {conn_arn} is linked by one or more graphs; unlink via UpdateAgentContext "
        "first, then retry DeleteConnection"
    ), f"conflict message {msg!r}"
    kept = ac.get_connection(connectionId=conn_id)
    assert (kept["id"], kept["status"]) == (conn_id, "ACTIVE"), (
        f"after the refused delete the connection reads {kept['id']!r}, {kept['status']!r}"
    )
    still = ac.get_agent_context(agentContextId=agent_id)
    assert still["status"] == "ACTIVE", f"the agent context reads {still['status']!r}"
    assert [m["connectionId"] for m in still["connectionMappings"]] in ([conn_id], [conn_arn]), (
        f"the agent context maps {still['connectionMappings']!r}"
    )

    ac.delete_agent_context(agentContextId=agent_id)
    _poll(ctx, lambda: _status(ac, agent_id), lambda st: st == "GONE",
          "agent context deletion", 240)
    ac.delete_connection(connectionId=conn_id)
    code, msg = _error(lambda: ac.get_connection(connectionId=conn_id))
    assert code == "ResourceNotFoundException", f"reading the deleted connection gave {code!r}"
    assert msg == f"Connection not found: {conn_id}", f"connection not-found message {msg!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
