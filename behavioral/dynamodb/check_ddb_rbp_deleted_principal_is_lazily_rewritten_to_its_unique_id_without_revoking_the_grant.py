"""ddb-rbp-deleted-principal-is-lazily-rewritten-to-its-unique-id-without-revoking-the-grant."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ddb-rbp-deleted-principal-is-lazily-rewritten-to-its-unique-id-without-revoking-the-grant"
GROUP = "resource-policy"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting the IAM role a table's resource policy names never revokes the grant: the policy
    keeps the SAME RevisionId while its Principal is lazily rewritten from the deleted role's ARN
    to its opaque unique id -- the rewrite is a read-time substitution, never a stored mutation.
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    arn = _make_table(ctx, ctx.unique_name("sim2real-rbp-prn-"))["TableArn"]
    partition = arn.split(":")[1]
    role_name = ctx.unique_name("sim2real-rbp-prn-role-")

    role_exists = True
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    role_arn, role_id = role["Arn"], role["RoleId"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name) if role_exists else None)

    doc = _doc(ctx, arn, ["dynamodb:GetItem"], principal=role_arn)
    rev = _put_policy_once_resolvable(ddb, arn, doc)
    served = _get_policy_or_code(ddb, arn)
    assert (isinstance(served, dict) and served["RevisionId"] == rev
            and _canon(json.loads(served["Policy"])) == _canon(doc)), (
        f"control: while {role_name!r} exists the policy names it by ARN, GET answered {served!r}"
    )

    iam.delete_role(RoleName=role_name)
    role_exists = False

    doc_by_id = _doc(ctx, arn, ["dynamodb:GetItem"], principal=role_id)

    def _served_by_id():
        got = _get_policy_or_code(ddb, arn)
        return got if isinstance(got, dict) and got.get("Policy", "").find(role_id) >= 0 else None

    rewritten = _poll_until(
        _served_by_id, timeout_s=_SETTLE_DEADLINE_S,
        description=f"GetResourcePolicy rewriting the deleted role {role_name!r}'s Principal to "
                    f"its unique id {role_id!r}",
    )
    assert rewritten["RevisionId"] == rev, (
        f"the lazy Principal rewrite must not mint a new revision; GET answered revision "
        f"{rewritten['RevisionId']!r}, expected the still-unchanged {rev!r}"
    )
    assert _canon(json.loads(rewritten["Policy"])) == _canon(doc_by_id), (
        f"once {role_name!r} is deleted, GetResourcePolicy must otherwise serve the same policy "
        f"with its Principal rewritten to the role's unique id {role_id!r}; got "
        f"{rewritten['Policy']!r}"
    )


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
    """A table with a policy update still pending answers ResourceInUseException; retry, bounded,
    and let anything else raise so a failed delete is never reported clean."""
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


def _put_policy_once_resolvable(ddb, arn: str, doc: dict) -> str:
    """PutResourcePolicy with the exact document that was just refused for naming an unresolvable
    principal, retried while a previous update is pending (ResourceInUseException) or the newly
    created principal has not yet propagated to IAM's read path (a transient ValidationException
    naming the principal) -- then polled until GET serves the returned revision."""
    from botocore.exceptions import ClientError

    policy = json.dumps(doc)
    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    while True:
        try:
            rev = ddb.put_resource_policy(ResourceArn=arn, Policy=policy)["RevisionId"]
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            transient = code == "ResourceInUseException" or (
                code == "ValidationException"
                and "principal" in exc.response["Error"].get("Message", "").lower())
            if not transient or time.monotonic() >= deadline:
                raise
        time.sleep(2)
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


def _poll_until(probe, *, timeout_s: float, description: str):
    """probe() until it returns a truthy value, polling every 2s within the bound."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if last:
            return last
        time.sleep(2)
    raise AssertionError(f"{description} did not happen within {timeout_s}s; last answer {last!r}")


def _get_policy_or_code(ddb, arn: str):
    """GetResourcePolicy's {Policy, RevisionId}, or the error code it raised."""
    from botocore.exceptions import ClientError

    try:
        resp = ddb.get_resource_policy(ResourceArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return {"Policy": resp["Policy"], "RevisionId": resp["RevisionId"]}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
