"""ddb-rbp-deleted-iam-user-principal-is-served-as-its-unique-id."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ddb-rbp-deleted-iam-user-principal-is-served-as-its-unique-id"
GROUP = "resource-policy"
SERVICES = ["dynamodb", "iam", "sts"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once the IAM user a table policy names is deleted, GetResourcePolicy serves that principal as the
    user's AIDA unique id instead of its ARN, so a recreated same-name user is not silently granted.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-unique-ids
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    arn = _make_table(ctx, ctx.unique_name("sim2real-rbp-uid-"))["TableArn"]
    user = ctx.unique_name("sim2real-rbp-user-")
    created = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]
    ctx.on_cleanup(lambda: _delete_user(iam, user))
    user_arn, uid = created["Arn"], created["UserId"]
    assert uid.startswith("AIDA"), f"an IAM user's unique id starts AIDA; CreateUser returned {uid!r}"

    doc = _doc(ctx, arn, ["dynamodb:GetItem", "dynamodb:PutItem"], principal=user_arn)
    rev = _put_policy_new_principal(ddb, arn, doc)
    named = json.loads(_await_revision(ddb, arn, rev)["Policy"])
    assert [s["Principal"] for s in named["Statement"]] == [{"AWS": user_arn}], (
        f"control: while the user exists the policy names it by ARN, served {named['Statement']!r}"
    )

    iam.delete_user(UserName=user)
    served = _poll(lambda: json.loads(_get_policy_or_code(ddb, arn)["Policy"]),
                   lambda d: d["Statement"][0]["Principal"] != {"AWS": user_arn},
                   timeout_s=300.0, interval_s=10.0,
                   description="the deleted user's ARN stops appearing in the table policy")
    assert served["Statement"][0]["Principal"] == {"AWS": uid}, (
        f"a deleted principal is served by its unique id {uid!r}; got {served['Statement'][0]['Principal']!r}"
    )
    rest = {k: v for k, v in served["Statement"][0].items() if k != "Principal"}
    want = {k: v for k, v in _canon(doc)["Statement"][0].items() if k != "Principal"}
    assert _canon({"Statement": [rest]})["Statement"][0] == want, (
        f"only the principal may change; the rest of the statement became {rest!r}"
    )


def _poll(probe, predicate, *, timeout_s: float, interval_s: float, description: str):
    """probe() until predicate holds; raises on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s; last observed {last!r}")


def _delete_user(iam, name: str) -> None:
    """Delete the user unless the check already did; any other failure raises."""
    from botocore.exceptions import ClientError

    try:
        iam.delete_user(UserName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise RuntimeError(f"could not delete user {name}: {exc}") from exc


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

    AWS re-serialises a stored policy (a one-element Action list becomes a bare string).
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


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises if fn() succeeds.

    ResourceInUseException (a previous policy put still applying) is retried, bounded.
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



#: A just-created IAM role or user is refused as "Invalid principal" by PutResourcePolicy, and is
#: not assumable / not yet honoured by DynamoDB, for some seconds (measured ~8 s for the principal,
#: up to minutes for authorization). No API reports either as converged, so the first use retries
#: the specific refusal within this bound -- never a fixed sleep.
_IAM_DEADLINE_S = 240


def _put_policy_new_principal(ddb, arn: str, doc) -> str:
    """_put_policy, also retrying the ValidationException a not-yet-propagated principal raises."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _IAM_DEADLINE_S
    while True:
        try:
            return _put_policy(ddb, arn, doc)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "ValidationException" or "principal" not in err["Message"].lower()
                    or time.monotonic() >= deadline):
                raise
        time.sleep(3)


def _make_role(ctx, label: str, inline_policy=None) -> str:
    """A role this account can assume, optionally with one inline identity policy. Returns its ARN."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-rbp-{label}-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    if inline_policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="identity",
                            PolicyDocument=json.dumps(inline_policy))
    return role_arn


def _delete_role(iam, name: str) -> None:
    from botocore.exceptions import ClientError

    try:
        for pname in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=name, PolicyName=pname)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise RuntimeError(f"could not delete role {name}: {exc}") from exc


def _as_role(ctx, role_arn: str, session_name: str | None = None):
    """A dynamodb client on a NEW session of role_arn; AccessDenied retried while the role propagates.

    Always new: DynamoDB caches an authorization decision per session after a policy change.
    """
    from botocore.exceptions import ClientError

    sts = ctx.client("sts")
    deadline = time.monotonic() + _IAM_DEADLINE_S
    while True:
        try:
            creds = sts.assume_role(RoleArn=role_arn,
                                    RoleSessionName=(session_name
                                                     or ctx.unique_name("sim2real-rbp-")[:64]),
                                    DurationSeconds=3600)["Credentials"]
            break
        except ClientError as exc:
            if (not exc.response["Error"]["Code"].startswith("AccessDenied")
                    or time.monotonic() >= deadline):
                raise
        time.sleep(3)
    session = ctx.client("dynamodb", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    # A session token minted milliseconds ago can be answered UnrecognizedClientException by
    # DynamoDB (measured). Any OTHER answer -- success or an authorization refusal -- proves the
    # token is recognised, so warm up on that, bounded, before the session is graded.
    while True:
        try:
            session.describe_limits()
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "UnrecognizedClientException"
                    or time.monotonic() >= deadline):
                break
        time.sleep(2)
    return session


#: Answers that mean "authorization or the session token has not converged yet", never a verdict:
#: a fresh session token is intermittently UnrecognizedClientException on DynamoDB for seconds
#: after AssumeRole returns, even after another call on it was recognised (measured).
_NOT_CONVERGED = ("AccessDeniedException", "UnrecognizedClientException")


def _until_allowed(fn, description: str):
    """fn(), retried while authorization has not converged (AccessDeniedException), bounded."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _IAM_DEADLINE_S
    while True:
        try:
            return fn()
        except ClientError as exc:
            pending = exc.response["Error"]["Code"] in _NOT_CONVERGED
            if not pending or time.monotonic() >= deadline:
                raise AssertionError(
                    f"{description} refused (retried within {_IAM_DEADLINE_S}s): "
                    f"{exc.response['Error']!r}"
                ) from exc
        time.sleep(3)


def _until_denied(fn, description: str):
    """Poll fn() until it raises AccessDeniedException; return (code, message). Bounded."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _IAM_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        try:
            last = fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "UnrecognizedClientException":
                return err["Code"], err.get("Message", "")
            last = err
        time.sleep(3)
    raise AssertionError(f"{description} was never refused within {_IAM_DEADLINE_S}s: {last!r}")


def _denied(fn):
    """(code, message) of the ClientError fn() raises; raise if it SUCCEEDS.

    UnrecognizedClientException (a session token not yet propagated) is retried, bounded."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _IAM_DEADLINE_S
    while True:
        try:
            result = fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "UnrecognizedClientException" and time.monotonic() < deadline:
                time.sleep(2)
                continue
            return err["Code"], err.get("Message", "")
        result = {k: v for k, v in (result or {}).items() if k != "ResponseMetadata"}
        raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
