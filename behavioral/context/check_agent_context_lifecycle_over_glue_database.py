"""agent-context-lifecycle-over-glue-database."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'agent-context-lifecycle-over-glue-database'
GROUP = 'agent-contexts'
SERVICES = ['context', 'glue', 'iam']

_ID = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
_CONN_ID = re.compile(r"^conn-[a-z0-9]+(-[a-z0-9]+)*$")
_DESCRIPTION = "Order tables kept in one catalog database"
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


def _all_agent_contexts(ac) -> list[dict]:
    """Every agent context summary, paging until no nextToken is returned."""
    items, token = [], None
    for _ in range(50):
        page = ac.list_agent_contexts(maxResults=100, **({"nextToken": token} if token else {}))
        items.extend(page["items"])
        token = page.get("nextToken")
        if not token:
            return items
    raise AssertionError("ListAgentContexts still returned a nextToken after 50 pages")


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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An agent context created over a Glue database connection reports its id, ARN, name,
    description and AWS owned encryption, reaches ACTIVE readable by id and by ARN, lists among
    the account's agent contexts, and after delete is not found, not listed and not deletable again.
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

    role = ctx.unique_name("sim2real-behav-ctx-ingest-")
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

    db = ctx.unique_name("sim2real_behav_ctx_db_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))

    conn = None
    for attempt in range(6):
        try:
            conn = ac.create_connection(
                name=ctx.unique_name("sim2real-behav-ctx-conn-"),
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

    name = ctx.unique_name("sim2real-behav-ctx-ac-")
    mapping = {
        "connectionId": conn_id,
        "ontologyMappings": [{"ontologyId": f"arn:aws:context:{region}::ontology/data"}],
        "pathSegments": [{"level": "glueDatabase", "id": db}],
    }
    created = ac.create_agent_context(
        name=name, description=_DESCRIPTION, connectionMappings=[mapping],
        tags={"sim2real": CHECK},
    )
    agent_id = created["id"]
    ctx.on_cleanup(lambda: _delete_agent_context(ctx, ac, agent_id))
    assert _ID.match(agent_id), f"agent context id {agent_id!r} breaks the documented pattern"
    arn = created["arn"]
    assert arn == f"arn:aws:context:{region}:{account}:agent-context/{agent_id}", (
        f"agent context ARN {arn!r} does not name id {agent_id!r} in this account and Region"
    )
    assert created["name"] == name, f"create echoed name {created['name']!r}, sent {name!r}"
    assert created["description"] == _DESCRIPTION, f"description {created['description']!r}"
    assert created["status"] in ("CREATING", "ACTIVE"), f"create status {created['status']!r}"
    assert created["encryptionConfig"] == {"encryptionMode": "AWS_OWNED"}, (
        f"encryption with no key given is {created['encryptionConfig']!r}"
    )

    active = _poll(ctx, lambda: ac.get_agent_context(agentContextId=agent_id),
                   lambda got: got["status"] in ("ACTIVE", "FAILED"), "agent context ACTIVE", 300)
    assert active["status"] == "ACTIVE", f"agent context ended {active['status']!r}"
    assert (active["id"], active["arn"], active["name"]) == (agent_id, arn, name), (
        f"GetAgentContext by id returned {active['id']!r}, {active['arn']!r}, {active['name']!r}"
    )
    mapped = active["connectionMappings"]
    assert len(mapped) == 1, f"connectionMappings {mapped!r}"
    assert mapped[0]["connectionId"] in (conn_id, conn["arn"]), f"mapping names {mapped[0]!r}"
    assert mapped[0]["type"] == "GLUE_DATA_CATALOG", f"mapping type {mapped[0].get('type')!r}"
    assert mapped[0]["pathSegments"] == [{"level": "glueDatabase", "id": db}], (
        f"path segments read back as {mapped[0].get('pathSegments')!r}"
    )
    by_arn = ac.get_agent_context(agentContextId=arn)
    assert (by_arn["id"], by_arn["name"], by_arn["status"]) == (agent_id, name, "ACTIVE"), (
        f"GetAgentContext by ARN returned {by_arn['id']!r}, {by_arn['name']!r}, {by_arn['status']!r}"
    )

    listed = [i for i in _all_agent_contexts(ac) if i["id"] == agent_id]
    assert len(listed) == 1, f"ListAgentContexts holds the new agent context {len(listed)} times"
    assert (listed[0].get("arn"), listed[0].get("name"), listed[0].get("status")) == (
        arn, name, "ACTIVE"), f"its summary reads {listed[0]!r}"
    assert listed[0].get("description") == _DESCRIPTION, f"summary {listed[0]!r}"

    ac.delete_agent_context(agentContextId=agent_id)
    _poll(ctx, lambda: _status(ac, agent_id), lambda st: st == "GONE",
          "agent context deletion", 240)
    code, msg = _error(lambda: ac.get_agent_context(agentContextId=agent_id))
    assert code == "ResourceNotFoundException", f"reading the deleted agent context gave {code!r}"
    assert msg == f"Agent context not found: {arn}", f"not-found message {msg!r}"
    remaining = [i["id"] for i in _all_agent_contexts(ac) if i["id"] == agent_id]
    assert remaining == [], f"the deleted agent context still lists: {remaining!r}"
    code, msg = _error(lambda: ac.delete_agent_context(agentContextId=agent_id))
    assert code == "ResourceNotFoundException", f"a second delete answered {code!r}: {msg!r}"
    assert msg == f"Agent context not found: {arn}", f"second delete message {msg!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
