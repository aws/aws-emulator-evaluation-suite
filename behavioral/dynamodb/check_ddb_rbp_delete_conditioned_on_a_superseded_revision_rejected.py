"""ddb-rbp-delete-conditioned-on-a-superseded-revision-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ddb-rbp-delete-conditioned-on-a-superseded-revision-rejected"
GROUP = "resource-policy"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A delete conditioned on a revision the table really held before a replacement is refused, and the newer policy stays.

    Only the current revision unlocks a conditional delete; the delete on it then reports that revision.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-rbp-sup-")
    arn = _make_table(ctx, name)["TableArn"]
    first = _put_policy(ddb, arn, _doc(ctx, arn, ["dynamodb:GetItem"]))
    newer = _doc(ctx, arn, ["dynamodb:GetItem", "dynamodb:Query"])
    current = _put_policy(ddb, arn, newer)
    assert current != first, f"replacing the policy kept revision {first!r}"

    got = _error(lambda: ddb.delete_resource_policy(ResourceArn=arn, ExpectedRevisionId=first))
    want = ("PolicyNotFoundException",
            "Resource-based policy not found for the provided ResourceArn: Requested update for "
            f"policy with revision id {first}, but the policy associated to target table {name} "
            f"has revision id {current}.")
    assert got == want, f"a delete conditioned on the superseded revision answered {got!r}, expected {want!r}"
    held = _get_policy_or_code(ddb, arn)
    assert isinstance(held, dict) and held["RevisionId"] == current, (
        f"after the refused delete GetResourcePolicy answered {held!r}, expected revision {current!r}"
    )
    assert _canon(json.loads(held["Policy"])) == _canon(newer), (
        f"after the refused delete the stored policy is {held['Policy']!r}, expected the replacement"
    )

    resp = _retry_in_use(lambda: ddb.delete_resource_policy(ResourceArn=arn, ExpectedRevisionId=current))
    assert resp.get("RevisionId") == current, (
        f"the delete on the current revision reported {resp.get('RevisionId')!r}, expected {current!r}"
    )
    last = _await_no_policy(ddb, arn)
    assert last == "PolicyNotFoundException", (
        f"GetResourcePolicy after the conditional delete answered {last!r}, expected PolicyNotFoundException"
    )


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


def _await_no_policy(ddb, arn: str) -> str:
    """Poll until GetResourcePolicy stops serving a document; return the code it then raises."""
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        last = _get_policy_or_code(ddb, arn)
        if not isinstance(last, dict):
            return last
        time.sleep(1)
    raise AssertionError(f"GetResourcePolicy still served {last!r} {_SETTLE_DEADLINE_S}s after the delete")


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
