"""agentic-retrieve-stream-ends-with-result."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'agentic-retrieve-stream-ends-with-result'
GROUP = 'agentic-retrieval'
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
    name = ctx.unique_name("sim2real-behav-ctxstr-ing-")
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



def _ready_agent_context(ctx):
    """An ACTIVE agent context over a catalog connection scoped to the check's own database
    and its one table."""
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    cx = ctx.client("context")
    _opt_in_discovery(ctx, glue)
    role_arn = _ingestion_role(ctx, iam)
    database = ctx.unique_name("sim2real_behav_ctxstr_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database, "Description": "Fleet maintenance logs"},
                         Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "truck_service", "Description": "Service visits of each truck",
        "StorageDescriptor": {"Columns": [
        {"Name": "truck_code", "Type": "string", "Comment": "Truck identifier"},
        {"Name": "service_days", "Type": "int", "Comment": "Days between services"},
        ]},
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name="truck_service"),
                             "EntityNotFoundException"))
    catalog = f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog"
    conn_id = cx.create_connection(
        name=ctx.unique_name("sim2real-behav-ctxstr-conn-"),
        dataSource={"type": "GLUE_DATA_CATALOG", "location": {"arn": catalog}},
        scope={"selectors": [{"path": [{"level": "glueCatalog", "id": catalog},
                                       {"level": "glueDatabase", "id": database}]}]},
        ingestionConfig={"roleArn": role_arn},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: cx.delete_connection(connectionId=conn_id))
    assert re.fullmatch(_ID, conn_id), f"connection id {conn_id!r} is off its pattern"
    ac_id = cx.create_agent_context(
        name=ctx.unique_name("sim2real-behav-ctxstr-ac-"),
        connectionMappings=[{
            "connectionId": conn_id,
            "ontologyMappings": [{"ontologyId": f"arn:aws:context:{ctx.region}::ontology/data"}],
        }],
        tags={"sim2real": CHECK},
    )["id"]

    def drop_agent_context() -> None:
        _teardown(lambda: cx.delete_agent_context(agentContextId=ac_id),
                  "ResourceNotFoundException")()
        _until(lambda: _agent_context_status(cx, ac_id), lambda s: s is None,
               budget_s=_budget(ctx, 600.0, 5.0), what="agent context gone")

    ctx.on_cleanup(drop_agent_context)
    assert re.fullmatch(_ID, ac_id), f"agent context id {ac_id!r} is off its pattern"
    got = _until(lambda: cx.get_agent_context(agentContextId=ac_id),
                 lambda g: g["status"] in ("ACTIVE", "FAILED"),
                 budget_s=_budget(ctx, 900.0), what="agent context ACTIVE")
    assert got["status"] == "ACTIVE", f"agent context settled as {got['status']!r}"
    return cx, ac_id, got["arn"]


def _catalog_synced(ctx, cx, ac_id: str) -> None:
    """Poll the non-billed change set list until the catalog sync of the connection publishes."""
    _until(lambda: cx.list_change_sets(agentContextId=ac_id, status="PUBLISHED",
                                       generatedBy="DATA_SOURCE_INGESTION")["items"],
           bool, budget_s=_budget(ctx, 900.0, 240.0), what="catalog sync PUBLISHED")


_EVENTS = {"traceEvent", "responseEvent", "result"}


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Once the catalog sync has published, AgenticRetrieveStream streams trace events naming the
    agent context as their source, answer chunks that join into the final answer, and one closing
    result event whose retrievedContext holds the concept a change set wrote.
    """
    cx, ac_id, ac_arn = _ready_agent_context(ctx)
    term = "serviceinterval" + ctx.unique_name("")[-8:]
    written = cx.create_change_set(agentContextId=ac_id, operations=[{"put": {"properties": {
        "nodeType": {"stringValue": "AWS::CONTEXT::CONCEPT"},
        "conceptId": {"stringValue": term},
        "canonicalName": {"stringValue": f"Truck {term}"},
        "description": {"stringValue": f"The {term} is the number of days between two services"
                                       " of a truck"},
    }}}])
    assert written["status"] == "PUBLISHED", f"change set answered {written['status']!r}"
    _catalog_synced(ctx, cx, ac_id)
    streamed = cx.agentic_retrieve_stream(
        agentContextId=ac_id,
        messages=[{"role": "USER", "content": f"What is the Truck {term}?"}],
        retrievalConfiguration={"maxIterations": 2},
    )
    events = list(streamed["stream"])
    kinds = [next(iter(e)) for e in events]
    assert set(kinds) <= _EVENTS, f"the stream carried events {sorted(set(kinds) - _EVENTS)!r}"
    assert kinds.count("result") == 1 and kinds[-1] == "result", (
        f"the stream must end with exactly one result event; event kinds were {kinds!r}"
    )
    traces = [e["traceEvent"] for e in events if "traceEvent" in e]
    assert traces, f"the stream carried no trace events; event kinds were {kinds!r}"
    sources = set()
    for trace in traces:
        attrs = trace["attributes"]
        assert trace["id"], f"trace event without an id: {trace!r}"
        assert attrs["step"] in ("Planning", "Retrieval"), f"trace step {attrs['step']!r}"
        assert attrs["status"] in ("IN_PROGRESS", "SUCCEEDED", "FAILED"), f"status {attrs!r}"
        for action in attrs.get("actions", []):
            sources.update(s["identifier"] for s in action.get("sourceRetrievers", []))
    assert ac_arn in sources, f"no retrieval named the agent context {ac_arn!r}: {sorted(sources)!r}"
    final = events[-1]["result"]
    chunks = "".join(e["responseEvent"]["text"] for e in events if "responseEvent" in e)
    assert isinstance(final["answer"], str) and final["answer"], f"final answer {final!r}"
    assert chunks == final["answer"], (
        f"streamed chunks {chunks!r} do not join into the final answer {final['answer']!r}"
    )
    kept = set()
    for entry in final["retrievedContext"]:
        assert entry["entityType"] in ("NODE", "EDGE", "DOCUMENT"), f"entry {entry!r}"
        kept.add(entry.get("nodeId"))
    assert f"concept:{term}" in kept, (
        f"the result's retrievedContext does not hold concept:{term}: {final['retrievedContext']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
