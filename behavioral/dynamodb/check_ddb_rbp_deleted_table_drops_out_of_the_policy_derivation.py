"""ddb-rbp-deleted-table-drops-out-of-the-policy-derivation."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ddb-rbp-deleted-table-drops-out-of-the-policy-derivation"
GROUP = "resource-policy-derivation"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a table that holds a policy takes its policy with it: Get and Put on its ARN answer ResourceNotFoundException.

    A list-then-probe derivation of policy tables must then drop it while the surviving policy table still serves its document.
    """
    ddb = ctx.client("dynamodb")
    tok = ctx.unique_name("sim2real-rbp-gone-")
    keep, gone, plain = f"{tok}-keep", f"{tok}-gone", f"{tok}-plain"
    arns = {n: _make_table(ctx, n)["TableArn"] for n in (gone, keep, plain)}
    keep_doc = _doc(ctx, arns[keep], ["dynamodb:GetItem"])
    gone_doc = _doc(ctx, arns[gone], ["dynamodb:Query"])
    _put_policy(ddb, arns[keep], keep_doc)
    _put_policy(ddb, arns[gone], gone_doc)
    before = _derive(ddb, tok)
    assert before == sorted([gone, keep]), f"before the delete the derivation found {before!r}"

    _retry_in_use(lambda: ddb.delete_table(TableName=gone))
    ddb.get_waiter("table_not_exists").wait(TableName=gone, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    want = ("ResourceNotFoundException", f"Requested resource not found: Table: {gone} not found")
    got = _await_refusal(lambda: ddb.get_resource_policy(ResourceArn=arns[gone]))
    assert got == want, f"GetResourcePolicy on the deleted table answered {got!r}, expected {want!r}"
    got = _error(lambda: ddb.put_resource_policy(ResourceArn=arns[gone], Policy=json.dumps(gone_doc)))
    assert got == want, f"PutResourcePolicy on the deleted table answered {got!r}, expected {want!r}"

    after = _await_derivation(ddb, tok, [keep])
    assert after == [keep], f"after the delete the derivation found {after!r}, expected {[keep]!r}"
    served = _get_policy_or_code(ddb, arns[keep])
    assert isinstance(served, dict) and _canon(json.loads(served["Policy"])) == _canon(keep_doc), (
        f"the surviving table's GetResourcePolicy answered {served!r}, expected its own document"
    )


def _derive(ddb, tok: str) -> list:
    """Every listed table this check created whose ARN answers GetResourcePolicy with a document."""
    from botocore.exceptions import ClientError

    names = sorted(n for page in ddb.get_paginator("list_tables").paginate()
                   for n in page["TableNames"] if n.startswith(tok))
    found = []
    for n in names:
        try:
            arn = ddb.describe_table(TableName=n)["Table"]["TableArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                continue
            raise
        if isinstance(_get_policy_or_code(ddb, arn), dict):
            found.append(n)
    return found


def _await_derivation(ddb, tok: str, want: list) -> list:
    """Poll the derivation until it reaches ``want``; a listing may show a deletion late."""
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    while True:
        got = _derive(ddb, tok)
        if got == want or time.monotonic() >= deadline:
            return got
        time.sleep(2)


def _await_refusal(fn) -> tuple:
    """Poll fn() while it still succeeds (a deletion may show late); return the (code, message) it raises."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() >= deadline:
            raise AssertionError(f"the call still succeeded {_SETTLE_DEADLINE_S}s after the table was deleted")
        time.sleep(2)


#: A resource-policy put is asynchronous: GetResourcePolicy may answer PolicyNotFoundException for
#: a few seconds after the put returns, and a further put or delete on the same table answers
#: ResourceInUseException until the previous update is applied. Every wait polls within this bound.
_SETTLE_DEADLINE_S = 180


def _doc(ctx, arn: str, actions) -> dict:
    """A one-statement policy granting the account root the given item actions on the table."""
    partition = arn.split(":")[1]
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": actions,
        "Resource": arn,
    }]}


def _canon(doc: dict) -> dict:
    """A policy document with every list-or-scalar field as a sorted list, so equal meaning compares equal."""
    def as_list(v):
        return sorted(v) if isinstance(v, list) else [v]

    out = {k: v for k, v in doc.items() if k != "Statement"}
    stmts = doc["Statement"] if isinstance(doc["Statement"], list) else [doc["Statement"]]
    canon = []
    for s in stmts:
        c = dict(s)
        for key in ("Action", "NotAction", "Resource", "NotResource"):
            if key in c:
                c[key] = as_list(c[key])
        if isinstance(c.get("Principal"), dict):
            c["Principal"] = {k: as_list(v) for k, v in c["Principal"].items()}
        canon.append(c)
    out["Statement"] = sorted(canon, key=lambda s: json.dumps(s, sort_keys=True))
    return out


def _make_table(ctx, name: str) -> dict:
    """A tagged on-demand table, ACTIVE, with its delete registered before anything else can fail."""
    ddb = ctx.client("dynamodb")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=name,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return ddb.describe_table(TableName=name)["Table"]


def _delete_table(ddb, name: str) -> None:
    """Teardown that raises on failure; retried while a policy update is still pending."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    while True:
        try:
            ddb.delete_table(TableName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() >= deadline:
                raise
        time.sleep(3)


def _retry_in_use(fn):
    """fn(), retried while the table still has a policy update pending (ResourceInUseException)."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    while True:
        try:
            return fn()
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "ResourceInUseException"
                    or time.monotonic() >= deadline):
                raise
        time.sleep(2)


def _put_policy(ddb, arn: str, doc: dict) -> str:
    """PutResourcePolicy, then polled until GET serves the returned revision; returns it."""
    rev = _retry_in_use(
        lambda: ddb.put_resource_policy(ResourceArn=arn, Policy=json.dumps(doc))
    )["RevisionId"]
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        last = _get_policy_or_code(ddb, arn)
        if isinstance(last, dict) and last["RevisionId"] == rev:
            return rev
        time.sleep(1)
    raise AssertionError(
        f"revision {rev!r} was never served by GetResourcePolicy within {_SETTLE_DEADLINE_S}s; "
        f"last answer {last!r}"
    )


def _get_policy_or_code(ddb, arn: str):
    """GetResourcePolicy's {Policy, RevisionId}, or the error code it raised."""
    from botocore.exceptions import ClientError

    try:
        resp = ddb.get_resource_policy(ResourceArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return {"Policy": resp["Policy"], "RevisionId": resp["RevisionId"]}


def _error(fn) -> tuple:
    """The (code, message) fn() raises once no policy update is pending; raises when it succeeds."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    while True:
        try:
            result = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceInUseException" and time.monotonic() < deadline:
                time.sleep(2)
                continue
            return code, exc.response["Error"].get("Message")
        result = {k: v for k, v in (result or {}).items() if k != "ResponseMetadata"}
        raise AssertionError(f"the call succeeded ({result!r}); real AWS rejects it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
