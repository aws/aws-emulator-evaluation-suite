"""ddb-rbp-public-principal-policy-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ddb-rbp-public-principal-policy-rejected"
GROUP = "resource-policy-validation"
SERVICES = ["dynamodb"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A policy granting Principal "*" with no condition is refused as unbounded access.

    Wire grades the error envelope; this grades that nothing was attached by the refused put and
    that the same statement scoped to the account is accepted on the same table.
    """
    ddb = ctx.client("dynamodb")
    arn = _make_table(ctx, ctx.unique_name("sim2real-rbp-pub-"))["TableArn"]
    public = _doc(ctx, arn, ["dynamodb:GetItem"])
    public["Statement"][0]["Principal"] = "*"

    code, msg = _error(lambda: ddb.put_resource_policy(ResourceArn=arn, Policy=json.dumps(public)))
    assert code == "ValidationException", (
        f"a public-principal policy answered {code!r}; real AWS refuses unbounded access with "
        f"ValidationException"
    )
    expected_msg = (
        "Resource-based policy grants unbounded access in one or more elements. Please revise "
        "the policy to ensure least-privilege form of access"
    )
    assert msg == expected_msg, f"expected message {expected_msg!r}, got {msg!r}"
    expected_not_found = f"Resource-based policy not found for the provided ResourceArn: {arn}"
    not_found_code, not_found_msg = _get_policy_or_error(ddb, arn)
    assert not_found_code == "PolicyNotFoundException", (
        f"the refused public policy is attached anyway (GET answered {not_found_code!r})"
    )
    assert not_found_msg == expected_not_found, (
        f"expected message {expected_not_found!r}, got {not_found_msg!r}"
    )
    ctl = _doc(ctx, arn, ["dynamodb:GetItem"])
    _put_policy(ddb, arn, ctl)
    served = _get_policy_or_code(ddb, arn)
    assert isinstance(served, dict) and _canon(json.loads(served["Policy"])) == _canon(ctl), (
        f"control: the account-scoped policy must be accepted and served, GET answered {served!r}"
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
                raise RuntimeError(f"could not delete table {name}: {exc}") from exc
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


def _get_policy_or_error(ddb, arn: str) -> tuple[str, str]:
    """GetResourcePolicy's (code, message) when it raises; the call succeeding fails the check."""
    from botocore.exceptions import ClientError

    try:
        resp = ddb.get_resource_policy(ResourceArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"GetResourcePolicy unexpectedly served a policy: {resp!r}")


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises, once no policy update is pending on the table.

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
