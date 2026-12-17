"""create-connection-client-token-reuse-with-other-name-refused."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-connection-client-token-reuse-with-other-name-refused"
GROUP = "connections"
SERVICES = ["context"]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; any error but the named not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remaining(ctx) -> float:
    left = ctx.time_left()
    return 600.0 if left is None else left


def _await_mode(ctx, glue, mode: str) -> None:
    stop = time.monotonic() + max(10.0, min(120.0, _remaining(ctx) - 60.0))
    current = None
    while time.monotonic() < stop:
        current = glue.get_catalog_discovery()["Mode"]
        if current == mode:
            return
        time.sleep(2)
    raise AssertionError(f"catalog discovery reads {current!r}; waited for {mode!r}")


def _with_discovery(ctx, glue) -> None:
    """Connections over a Glue Data Catalog need the Region opted in; the old mode is restored."""
    if glue.get_catalog_discovery()["Mode"] == "OPTED_IN":
        return

    def undo() -> None:
        glue.put_catalog_discovery(Mode="OPTED_OUT")
        _await_mode(ctx, glue, "OPTED_OUT")

    ctx.on_cleanup(undo)
    glue.put_catalog_discovery(Mode="OPTED_IN")
    _await_mode(ctx, glue, "OPTED_IN")


def _producer_role(ctx, iam) -> str:
    role = ctx.unique_name("sim2real-behav-ctx-tok-")
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", arn), (
        f"CreateRole ARN has an unexpected form: {arn!r}"
    )
    return arn


def _names_listed(cx, wanted) -> dict:
    """Connection ids by name, for the names in ``wanted``, across every page."""
    hits: dict = {}
    kwargs: dict = {}
    while True:
        page = cx.list_connections(**kwargs)
        for item in page["items"]:
            if item.get("name") in wanted:
                hits.setdefault(item["name"], []).append(item["id"])
        if not page.get("nextToken"):
            return hits
        kwargs = {"nextToken": page["nextToken"]}


def _refused(fn):
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a connection: {out.get('id')!r} {out.get('name')!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Retrying CreateConnection with the same clientToken and request returns the original
    connection, while the token with a different name is refused, creates nothing and leaves
    the original connection unchanged.

    Reference: https://docs.aws.amazon.com/context/latest/APIReference/API_CreateConnection.html
    """
    cx = ctx.client("context")
    glue = ctx.client("glue")
    iam = ctx.client("iam")

    _with_discovery(ctx, glue)
    role_arn = _producer_role(ctx, iam)
    catalog = f"arn:{role_arn.split(':')[1]}:glue:{ctx.region}:{ctx.account}:catalog"

    db = ctx.unique_name("sim2real_behav_ctx_tok_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))

    token = str(uuid.uuid4())
    first_name = ctx.unique_name("sim2real-behav-ctx-tok-a-")
    other_name = ctx.unique_name("sim2real-behav-ctx-tok-b-")
    request = {
        "clientToken": token,
        "dataSource": {"type": "GLUE_DATA_CATALOG", "location": {"arn": catalog}},
        "scope": {"selectors": [{"path": [{"level": "glueCatalog", "id": catalog},
                                          {"level": "glueDatabase", "id": db}]}]},
        "ingestionConfig": {"roleArn": role_arn},
    }

    first = None
    wait = 2.0
    for attempt in range(8):
        try:
            first = cx.create_connection(name=first_name, **request)
            break
        except ClientError as exc:
            # The service may not be allowed to pass a role IAM has only just created.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(wait)
            wait = min(wait * 2, 20.0)
    conn_id = first["id"]
    ctx.on_cleanup(lambda cid=conn_id: cx.delete_connection(connectionId=cid))
    assert re.fullmatch(r"conn-[a-z0-9]+(-[a-z0-9]+)*", conn_id), f"connection id {conn_id!r}"

    again = cx.create_connection(name=first_name, **request)
    assert (again["id"], again["arn"], again["name"]) == (conn_id, first["arn"], first_name), (
        f"an identical retry returned {again['id']!r} {again['name']!r}, not the original connection"
    )
    assert again["createdAt"] == first["createdAt"], (
        f"the retry reports createdAt {again['createdAt']!r}, the original {first['createdAt']!r}"
    )

    fields = ("id", "arn", "name", "dataSource", "scope", "ingestionConfig", "createdAt")
    before = cx.get_connection(connectionId=conn_id)
    before = {k: before.get(k) for k in fields}

    code, message = _refused(lambda: cx.create_connection(name=other_name, **request))
    assert (code, message) == ("ValidationException", (
        "Invalid value for `clientToken`: the clientToken was already used with a different "
        "request. Reuse a token only to retry an identical request; send a new token to create "
        "a different connection."
    )), (
        f"reusing the token with another name answered {code!r}: {message!r}"
    )

    stored = cx.get_connection(connectionId=conn_id)
    after = {k: stored.get(k) for k in fields}
    assert after == before, f"the refused retry changed the original connection: {before!r} -> {after!r}"

    stop = time.monotonic() + max(10.0, min(120.0, _remaining(ctx) - 60.0))
    while True:
        listed = _names_listed(cx, {first_name, other_name})
        if first_name in listed or time.monotonic() >= stop:
            break
        time.sleep(2)
    assert listed == {first_name: [conn_id]}, (
        f"ListConnections holds {listed!r} for the two names; expected only the original connection"
    )
    # A listing that lags would hide a late second connection: keep reading over a settle window.
    settle = time.monotonic() + max(5.0, min(20.0, _remaining(ctx) - 60.0))
    while time.monotonic() < settle:
        time.sleep(2)
        listed = _names_listed(cx, {first_name, other_name})
        assert listed == {first_name: [conn_id]}, (
            f"ListConnections later holds {listed!r} for the two names; expected only the original"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
