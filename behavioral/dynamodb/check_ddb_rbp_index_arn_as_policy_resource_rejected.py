"""ddb-rbp-index-arn-as-policy-resource-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ddb-rbp-index-arn-as-policy-resource-rejected"
GROUP = "resource-policy-validation"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A GSI's ARN is not a policy-bearing resource: GetResourcePolicy and PutResourcePolicy both
    refuse it with the exact ValidationException real AWS returns, even on an index live on a
    table that itself accepts policies — pinning the refusal to the resource TYPE.
    """
    ddb = ctx.client("dynamodb")
    table = _make_table(
        ctx, ctx.unique_name("sim2real-rbp-idx-"),
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"},
                              {"AttributeName": "g", "AttributeType": "S"}],
        GlobalSecondaryIndexes=[{"IndexName": "byG",
                                  "KeySchema": [{"AttributeName": "g", "KeyType": "HASH"}],
                                  "Projection": {"ProjectionType": "KEYS_ONLY"}}])
    arn = table["TableArn"]
    index_arn = table["GlobalSecondaryIndexes"][0]["IndexArn"]
    assert index_arn == f"{arn}/index/byG", f"the GSI's ARN is {index_arn!r}"

    expected_arn_msg = (
        "One or more parameter values were invalid: Invalid resource arn provided, only table "
        f"or stream is accepted. Provided resource arn: {index_arn}"
    )
    got = _error_code(lambda: ddb.get_resource_policy(ResourceArn=index_arn))
    assert got == ("ValidationException", expected_arn_msg), (
        f"GetResourcePolicy on an index ARN answered {got!r}, expected "
        f"('ValidationException', {expected_arn_msg!r})"
    )
    put = _error_code(lambda: ddb.put_resource_policy(
        ResourceArn=index_arn, Policy=json.dumps(_doc(ctx, index_arn, ["dynamodb:Query"]))))
    assert put == ("ValidationException", expected_arn_msg), (
        f"PutResourcePolicy on an index ARN answered {put!r}, expected "
        f"('ValidationException', {expected_arn_msg!r})"
    )
    expected_not_found = f"Resource-based policy not found for the provided ResourceArn: {arn}"
    not_found = _get_policy_or_code(ddb, arn)
    assert not_found == ("PolicyNotFoundException", expected_not_found), (
        f"the refused index put attached a policy to the parent table, GET answered {not_found!r}, "
        f"expected ('PolicyNotFoundException', {expected_not_found!r})"
    )
    ctl = _doc(ctx, arn, ["dynamodb:Query"])
    _put_policy(ddb, arn, ctl)
    served = _get_policy_or_code(ddb, arn)
    assert isinstance(served, dict) and _canon(json.loads(served["Policy"])) == _canon(ctl), (
        f"control: the parent table's own policy must be accepted and served, GET answered {served!r}"
    )


# ===== helpers =====
#: A resource-policy put is ASYNCHRONOUS on real AWS: GetResourcePolicy answers
#: PolicyNotFoundException for about 2 s after the put returns a RevisionId, and a further put or
#: delete on the same table answers ResourceInUseException for about 15 s (measured, us-west-2).
#: Every wait polls its condition within this bound; none is a fixed sleep.
_SETTLE_DEADLINE_S = 180


def _doc(ctx, arn: str, actions, *, principal=None, effect="Allow", version="2012-10-17",
         sid=None) -> dict:
    """One-statement policy: one principal, item actions, the resource."""
    partition = arn.split(":")[1]
    stmt = {
        "Effect": effect,
        "Principal": {"AWS": principal or f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": actions,
        "Resource": arn,
    }
    if sid:
        stmt = {"Sid": sid, **stmt}
    doc = {"Statement": [stmt]}
    if version is not None:
        doc = {"Version": version, **doc}
    return doc


def _canon(doc: dict) -> dict:
    """A policy document with every list-or-scalar field as a sorted list.

    Real AWS stores the document re-serialised: whitespace is dropped and a one-element Action
    list comes back as a bare string (measured). Both spellings mean the same policy, so the
    comparison is over meaning, never over bytes.
    """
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


def _make_table(ctx, name: str, *, region=None, **extra) -> dict:
    """An on-demand table, ACTIVE, with its delete registered before anything else can fail."""
    ddb = ctx.client("dynamodb", region=region)
    kwargs = {
        "TableName": name,
        "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
        "BillingMode": "PAY_PER_REQUEST",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    kwargs.update(extra)
    ddb.create_table(**kwargs)
    ctx.on_cleanup(lambda: _delete_table(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=name,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return ddb.describe_table(TableName=name)["Table"]


def _delete_table(ddb, name: str) -> None:
    """A table with a policy update still pending answers ResourceInUseException; retry, bounded."""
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


def _put_policy(ddb, arn: str, doc, **kwargs) -> str:
    """PutResourcePolicy (retried while a previous update is pending), then polled until GET serves
    the returned revision. Returns that RevisionId."""
    policy = doc if isinstance(doc, str) else json.dumps(doc)
    rev = _retry_in_use(
        lambda: ddb.put_resource_policy(ResourceArn=arn, Policy=policy, **kwargs)
    )["RevisionId"]
    _await_revision(ddb, arn, rev)
    return rev


def _await_revision(ddb, arn: str, rev: str) -> dict:
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        last = _get_policy_or_code(ddb, arn)
        if isinstance(last, dict) and last["RevisionId"] == rev:
            return last
        time.sleep(1)
    raise AssertionError(
        f"revision {rev!r} of the policy on {arn} was never served by GetResourcePolicy within "
        f"{_SETTLE_DEADLINE_S}s; last answer {last!r}"
    )


def _await_no_policy(ddb, arn: str) -> tuple[str, str]:
    """Poll until GetResourcePolicy stops serving a document; return the (code, message) it then raises."""
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        last = _get_policy_or_code(ddb, arn)
        if not isinstance(last, dict):
            return last
        time.sleep(1)
    raise AssertionError(
        f"GetResourcePolicy on {arn} still served {last!r} {_SETTLE_DEADLINE_S}s after the "
        f"policy was removed"
    )


def _get_policy_or_code(ddb, arn: str):
    """GetResourcePolicy's {Policy, RevisionId}, or the (code, message) it raised."""
    from botocore.exceptions import ClientError

    try:
        resp = ddb.get_resource_policy(ResourceArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return {"Policy": resp["Policy"], "RevisionId": resp["RevisionId"]}


def _error_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises, once no policy update is pending on the table.

    ResourceInUseException is retried (bounded) because it reports the PREVIOUS put still being
    applied, never a verdict on this call. Raises when the call SUCCEEDS instead of returning a
    falsy sentinel: an emulator accepting input real AWS rejects is the strongest signal there is.
    """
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
            return code, exc.response["Error"].get("Message", "")
        result = {k: v for k, v in (result or {}).items() if k != "ResponseMetadata"}
        raise AssertionError(f"the call succeeded ({result!r}); real AWS rejects it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
