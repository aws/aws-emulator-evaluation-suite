"""resource-policy-put-get-delete-round-trip."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'resource-policy-put-get-delete-round-trip'
GROUP = 'resource-policy'
SERVICES = ['context', 'glue', 'iam']

_AC_ARN = r"^arn:aws[a-z-]*:context:{region}:{account}:agent-context/[a-z0-9]+(-[a-z0-9]+)*$"
_REVISION = re.compile(r"^[\x21-\x7E]{1,255}$")
_ID = re.compile(r"^(?=.{1,64}$)[a-z0-9]+(-[a-z0-9]+)*$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _poll(ctx, read, done, what: str, want: float = 300.0):
    """Read until ``done(value)``; raise naming the last value when the deadline passes."""
    deadline = time.monotonic() + _cap(ctx, want)
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read was {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _gone(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _agent_context(ctx, client, glue, iam) -> str:
    """An ACTIVE agent context over a connection to a Glue database of the check's own; its ARN."""
    account, region = ctx.account, ctx.region

    def mode() -> str:
        return glue.get_catalog_discovery()["Mode"]

    prior = mode()

    def restore() -> None:
        if prior == "OPTED_IN":
            return
        glue.put_catalog_discovery(Mode="OPTED_OUT")
        _poll(ctx, mode, lambda m: m == "OPTED_OUT",
              "catalog discovery did not return to OPTED_OUT", 240.0)

    ctx.on_cleanup(restore)
    if prior != "OPTED_IN":
        glue.put_catalog_discovery(Mode="OPTED_IN")
        _poll(ctx, mode, lambda m: m == "OPTED_IN", "catalog discovery did not reach OPTED_IN", 240.0)

    db = ctx.unique_name("sim2real_behav_ctxpol_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    catalog_arn = f"arn:aws:glue:{region}:{account}:catalog"

    role = ctx.unique_name("sim2real-behav-ctxpol-ing-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole",
                       "Condition": {"StringEquals": {"aws:SourceAccount": account}}}],
    }), Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="send-metadata", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "context:IngestAgentContext", "Resource": "*",
             "Condition": {"StringEquals": {"aws:ResourceAccount": "${aws:PrincipalAccount}"}}},
            {"Effect": "Allow", "Action": "glue:SendMetadata", "Resource": catalog_arn},
        ],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="send-metadata"),
                             "NoSuchEntity"))

    request = {
        "name": ctx.unique_name("sim2real-behav-ctxpol-conn-"),
        "dataSource": {"type": "GLUE_DATA_CATALOG", "location": {"arn": catalog_arn}},
        "scope": {"selectors": [{"path": [{"level": "glueCatalog", "id": catalog_arn},
                                          {"level": "glueDatabase", "id": db}]}]},
        "ingestionConfig": {"roleArn": role_arn},
        "tags": {"sim2real": CHECK},
    }
    delay = 2.0
    for attempt in range(8):
        # A role or opt-in made moments earlier can take a few seconds to be honoured.
        try:
            conn_id = client.create_connection(**request)["id"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)

    def drop_connection() -> None:
        client.delete_connection(connectionId=conn_id)
        _poll(ctx, lambda: _gone(lambda: client.get_connection(connectionId=conn_id)), bool,
              f"connection {conn_id} still readable after delete")

    ctx.on_cleanup(_teardown(drop_connection, "ResourceNotFoundException"))
    assert _ID.match(conn_id), f"CreateConnection id {conn_id!r} is off the documented pattern"

    ac = client.create_agent_context(
        name=ctx.unique_name("sim2real-behav-ctxpol-ac-"),
        connectionMappings=[{
            "connectionId": conn_id,
            "ontologyMappings": [{"ontologyId": f"arn:aws:context:{region}::ontology/data"}],
        }],
        tags={"sim2real": CHECK},
    )
    ac_id, ac_arn = ac["id"], ac["arn"]

    def drop_agent_context() -> None:
        client.delete_agent_context(agentContextId=ac_id)
        _poll(ctx, lambda: _gone(lambda: client.get_agent_context(agentContextId=ac_id)), bool,
              f"agent context {ac_id} still readable after delete", 600.0)

    ctx.on_cleanup(_teardown(drop_agent_context, "ResourceNotFoundException"))
    assert _ID.match(ac_id), f"CreateAgentContext id {ac_id!r} is off the documented pattern"
    assert ac_arn.endswith(f"/{ac_id}"), f"CreateAgentContext arn {ac_arn!r} does not end in its id {ac_id!r}"
    assert re.match(_AC_ARN.format(region=region, account=account), ac_arn), (
        f"CreateAgentContext arn {ac_arn!r} is not an agent-context ARN in this account and Region"
    )
    status = _poll(ctx, lambda: client.get_agent_context(agentContextId=ac_id)["status"],
                   lambda s: s in ("ACTIVE", "FAILED"), "agent context never settled", 600.0)
    assert status == "ACTIVE", f"agent context settled as {status!r}, expected 'ACTIVE'"
    return ac_arn


def _policy(ctx, ac_arn: str, actions: list[str]) -> str:
    """A resource policy granting the caller's own account ``actions`` on the agent context."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Sid": "OwnAccountRead", "Effect": "Allow",
                       "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": actions, "Resource": ac_arn}],
    })


def _minified(policy: str) -> str:
    """The policy as AWS stores it: compact JSON, a one-element Action list as its string."""
    doc = json.loads(policy)
    for stmt in doc["Statement"]:
        if isinstance(stmt["Action"], list) and len(stmt["Action"]) == 1:
            stmt["Action"] = stmt["Action"][0]
    return json.dumps(doc, separators=(",", ":"))


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An agent context starts with no resource policy; PutResourcePolicy stores one under a revision
    that GetResourcePolicy returns with the policy, and DeleteResourcePolicy at that revision removes it.

    Reference: https://docs.aws.amazon.com/context/latest/APIReference/API_PutResourcePolicy.html
    """
    client = ctx.client("context")
    ac_arn = _agent_context(ctx, client, ctx.client("glue"), ctx.client("iam"))
    absent = f"No resource policy is attached to {ac_arn}"

    code, msg = _error(lambda: client.get_resource_policy(resourceArn=ac_arn))
    assert (code, msg) == ("ResourceNotFoundException", absent), (
        f"GetResourcePolicy on a new agent context answered {code!r} {msg!r}"
    )

    sent = _policy(ctx, ac_arn, ["context:GetAgentContext"])
    put = client.put_resource_policy(resourceArn=ac_arn, policy=sent)
    assert put["resourceArn"] == ac_arn, f"PutResourcePolicy echoed {put['resourceArn']!r}"
    revision = put["revisionId"]
    assert _REVISION.match(revision), f"PutResourcePolicy revisionId {revision!r} is off pattern"

    got = client.get_resource_policy(resourceArn=ac_arn)
    assert got["resourceArn"] == ac_arn, f"GetResourcePolicy named {got['resourceArn']!r}"
    assert got["revisionId"] == revision, (
        f"GetResourcePolicy revision {got['revisionId']!r} differs from the put's {revision!r}"
    )
    assert got["policy"] == _minified(sent), (
        f"GetResourcePolicy returned policy {got['policy']!r}, expected {_minified(sent)!r}"
    )

    deleted = client.delete_resource_policy(resourceArn=ac_arn, expectedRevisionId=revision)
    deleted.pop("ResponseMetadata", None)
    assert deleted == {}, f"DeleteResourcePolicy answered {deleted!r}, expected an empty body"

    def after() -> tuple[str, str]:
        try:
            left = client.get_resource_policy(resourceArn=ac_arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        return "present", left["revisionId"]

    code, msg = _poll(ctx, after, lambda r: r[0] != "present",
                      "the resource policy is still readable after its delete")
    assert (code, msg) == ("ResourceNotFoundException", absent), (
        f"GetResourcePolicy after the delete answered {code!r} {msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
