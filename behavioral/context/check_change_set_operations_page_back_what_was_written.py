"""change-set-operations-page-back-what-was-written."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-set-operations-page-back-what-was-written"
GROUP = "change-sets"
SERVICES = ["context", "glue", "iam"]

#: Agent context creation and deletion are asynchronous.
_CONTEXT_WAIT_S = 600.0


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
    return want if left is None else max(5.0, min(want, left - 90.0))


def _until(ctx, read, done, what: str, want_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` at the deadline."""
    deadline = time.monotonic() + _cap(ctx, want_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {value!r}")
        time.sleep(2)


def _gone(fn) -> bool:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _ensure_catalog_discovery(ctx, glue) -> None:
    """Opt the Region in to Glue Catalog Discovery for the check; restore the prior mode after."""
    prior = glue.get_catalog_discovery().get("Mode") or "OPTED_OUT"
    if prior == "OPTED_IN":
        return

    def restore() -> None:
        glue.put_catalog_discovery(Mode=prior)
        _until(ctx, lambda: glue.get_catalog_discovery().get("Mode"), lambda m: m == prior,
               f"catalog discovery did not return to {prior}", 90.0)

    ctx.on_cleanup(restore)
    glue.put_catalog_discovery(Mode="OPTED_IN")
    _until(ctx, lambda: glue.get_catalog_discovery()["Mode"], lambda m: m == "OPTED_IN",
           "catalog discovery did not reach OPTED_IN", 90.0)


def _delete_connection(ctx, cx, conn_id: str) -> None:
    _teardown(lambda: cx.delete_connection(connectionId=conn_id), "ResourceNotFoundException")()
    _until(ctx, lambda: _gone(lambda: cx.get_connection(connectionId=conn_id)), bool,
           "connection still readable after its delete", 120.0)


def _delete_agent_context(ctx, cx, ac_id: str) -> None:
    _teardown(lambda: cx.delete_agent_context(agentContextId=ac_id), "ResourceNotFoundException")()
    _until(ctx, lambda: _gone(lambda: cx.get_agent_context(agentContextId=ac_id)), bool,
           "agent context still readable after its delete", _CONTEXT_WAIT_S)


def _retry_role(fn):
    """Call ``fn``, retried while a just-created role is not yet usable by the service."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            msg = exc.response["Error"].get("Message", "")
            if attempt == 7 or code not in ("AccessDeniedException", "ValidationException") \
                    or "role" not in msg.lower():
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _all_operations(cx, ac_id: str, cs_id: str) -> tuple[list, int]:
    """Every listed operation, one per page, and the number of pages read."""
    items, token, pages = [], None, 0
    while True:
        kwargs = {"agentContextId": ac_id, "changeSetId": cs_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = cx.list_change_set_operations(**kwargs)
        pages += 1
        assert len(page["items"]) <= 1, f"a maxResults=1 page held {len(page['items'])} items"
        items += page["items"]
        token = page.get("nextToken")
        if not token:
            return items, pages
        assert pages < 10, "ListChangeSetOperations kept returning a nextToken"


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListChangeSetOperations pages back, in order, the node puts a change set wrote, each under
    the node id its ontology type derives and with its properties as written; a change set id
    never created is not found.
    """
    cx = ctx.client("context")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    tag_value = CHECK

    _ensure_catalog_discovery(ctx, glue)

    db = ctx.unique_name("sim2real_behav_ctx_cs_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db, "Description": "agent context source"},
                         Tags={"sim2real": tag_value})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))

    role_name = ctx.unique_name("sim2real-behav-ctx-cs-ingest-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": tag_value}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}",
                        role_arn), f"role ARN {role_arn!r} is not this account's role"
    partition = role_arn.split(":")[1]
    catalog_arn = f"arn:{partition}:glue:{ctx.region}:{ctx.account}:catalog"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "context:IngestAgentContext", "Resource": "*",
         "Condition": {"ArnLike": {"context:SourceArn": [catalog_arn, f"{catalog_arn}/*"]}}},
        {"Effect": "Allow", "Action": "glue:SendMetadata", "Resource": catalog_arn},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="ingest", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="ingest"), "NoSuchEntity"))

    conn = _retry_role(lambda: cx.create_connection(
        name=ctx.unique_name("sim2real-behav-ctx-cs-conn-")[:63],
        dataSource={"type": "GLUE_DATA_CATALOG", "location": {"arn": catalog_arn}},
        scope={"selectors": [{"path": [{"level": "glueCatalog", "id": catalog_arn},
                                       {"level": "glueDatabase", "id": db}]}]},
        ingestionConfig={"roleArn": role_arn},
        tags={"sim2real": tag_value},
    ))
    conn_id = conn["id"]
    ctx.on_cleanup(lambda: _delete_connection(ctx, cx, conn_id))
    assert re.fullmatch(r"conn-[0-9a-f]{32}", conn_id), f"connection id {conn_id!r}"

    ac = cx.create_agent_context(
        name=ctx.unique_name("sim2real-behav-ctx-cs-ac-")[:63],
        description="change set listing",
        connectionMappings=[{
            "connectionId": conn_id,
            "ontologyMappings": [{"ontologyId": f"arn:{partition}:context:{ctx.region}::ontology/data"}],
            "pathSegments": [{"level": "glueDatabase", "id": db}],
        }],
        tags={"sim2real": tag_value},
    )
    ac_id = ac["id"]
    ctx.on_cleanup(lambda: _delete_agent_context(ctx, cx, ac_id))
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", ac_id) and len(ac_id) <= 64, (
        f"agent context id {ac_id!r} is off the documented pattern")
    assert ac["arn"] == f"arn:{partition}:context:{ctx.region}:{ctx.account}:agent-context/{ac_id}", (
        f"agent context ARN {ac['arn']!r} does not name {ac_id!r}")
    ready = _until(ctx, lambda: cx.get_agent_context(agentContextId=ac_id),
                   lambda r: r["status"] in ("ACTIVE", "FAILED"),
                   "agent context did not become ACTIVE", _CONTEXT_WAIT_S)
    assert ready["status"] == "ACTIVE", f"agent context settled as {ready['status']!r}"

    written = [
        {"put": {"properties": {"nodeType": {"stringValue": "AWS::CONTEXT::CONCEPT"},
                                "conceptId": {"stringValue": "active-customer"},
                                "canonicalName": {"stringValue": "active customer"},
                                "definition": {"stringValue": "a customer with an order in 90 days"}}}},
        {"put": {"properties": {"nodeType": {"stringValue": "AWS::CONTEXT::METRIC"},
                                "metricId": {"stringValue": "monthly-revenue"},
                                "name": {"stringValue": "monthly revenue"},
                                "unit": {"stringValue": "USD"}}}},
    ]
    # The Data ontology builds these node ids from each type's identity property.
    node_ids = ["concept:active-customer", "metric:monthly-revenue"]
    cs = cx.create_change_set(agentContextId=ac_id, operations=written)
    cs_id = cs["id"]
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", cs_id) and len(cs_id) <= 64, (
        f"change set id {cs_id!r} is off the documented pattern")
    settled = _until(ctx, lambda: cx.get_change_set(agentContextId=ac_id, changeSetId=cs_id),
                     lambda r: r["status"] in ("PUBLISHED", "FAILED", "SUPPRESSED"),
                     "change set did not reach a terminal status", 300.0)
    assert settled["status"] == "PUBLISHED", f"change set settled as {settled['status']!r}"

    items, pages = _all_operations(cx, ac_id, cs_id)
    assert pages == 2, f"two operations at maxResults=1 came back over {pages} pages"
    listed = [(list(i), i["put"]["entity"], i["put"]["properties"]) for i in items if "put" in i]
    assert len(listed) == 2 == len(items), f"listed operations were {items!r}"
    for index, (members, entity, props) in enumerate(listed):
        assert members == ["put"], f"operation {index} set members {members!r}"
        assert entity == {"nodeId": node_ids[index]}, (
            f"operation {index} listed entity {entity!r}, not node {node_ids[index]!r}")
        assert props == written[index]["put"]["properties"], (
            f"operation {index} listed properties {props!r}, wrote "
            f"{written[index]['put']['properties']!r}")

    missing = "cs-" + "0" * 32
    code, msg = _error(lambda: cx.list_change_set_operations(agentContextId=ac_id,
                                                             changeSetId=missing))
    assert (code, msg) == ("ResourceNotFoundException", f"ChangeSet not found: {missing}"), (
        f"listing a change set never created gave {(code, msg)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
