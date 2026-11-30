"""ddb-rbp-omitted-policy-version-defaults-to-2008-10-17."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ddb-rbp-omitted-policy-version-defaults-to-2008-10-17"
GROUP = "resource-policy"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A policy put with no Version element is stored with Version 2008-10-17, the IAM default.

    The default matters because policy variables only evaluate under 2012-10-17, so a silently
    substituted version changes what the policy means, not just its text.
    """
    ddb = ctx.client("dynamodb")
    tok = ctx.unique_name("sim2real-rbp-ver-")
    bare = _make_table(ctx, f"{tok}-bare")["TableArn"]
    declared = _make_table(ctx, f"{tok}-declared")["TableArn"]

    _put_policy(ddb, bare, _doc(ctx, bare, ["dynamodb:GetItem"], version=None))
    _put_policy(ddb, declared, _doc(ctx, declared, ["dynamodb:GetItem"]))

    stored_bare = json.loads(_get_policy_or_code(ddb, bare)["Policy"])
    stored_declared = json.loads(_get_policy_or_code(ddb, declared)["Policy"])
    assert stored_declared.get("Version") == "2012-10-17", (
        f"control: a declared Version must survive, got {stored_declared!r}"
    )
    assert stored_bare.get("Version") == "2008-10-17", (
        f"a policy put without Version is stored as {stored_bare!r}; real AWS fills in the IAM "
        f"default Version 2008-10-17"
    )
    assert _canon({k: v for k, v in stored_bare.items() if k != "Version"}) == _canon(
        _doc(ctx, bare, ["dynamodb:GetItem"], version=None)), (
        f"apart from the defaulted Version the stored policy {stored_bare!r} must be unchanged"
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


def _await_no_policy(ddb, arn: str) -> str:
    """Poll until GetResourcePolicy stops serving a document; return the code it then raises."""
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
    """GetResourcePolicy's {Policy, RevisionId}, or the error code it raised."""
    from botocore.exceptions import ClientError

    try:
        resp = ddb.get_resource_policy(ResourceArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return {"Policy": resp["Policy"], "RevisionId": resp["RevisionId"]}


def _error_code(fn) -> str:
    """The AWS error code fn() raises, once no policy update is pending on the table.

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
            return code
        result = {k: v for k, v in (result or {}).items() if k != "ResponseMetadata"}
        raise AssertionError(f"the call succeeded ({result!r}); real AWS rejects it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
