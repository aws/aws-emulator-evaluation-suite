"""ddb-rbp-cli-derivation-matches-the-sdk-derivation."""

from __future__ import annotations

import json
import time
import subprocess

from fidelity_tests_runner import require_tools
from behavioral_harness import tags

CHECK = "ddb-rbp-cli-derivation-matches-the-sdk-derivation"
GROUP = "resource-policy-derivation"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The CLI -- a second client stack with its own pagination, --query projection and
    error-to-exit-code mapping -- derives the same per-region policy tables as the SDK, and its
    refusal on a policy-less table names PolicyNotFoundException rather than any failure.
    """
    require_tools("aws")
    regions = (ctx.region, _other_region(ctx.region))
    tok = ctx.unique_name("sim2real-rbp-cli-")
    want = {}
    for region in regions:
        ddb = ctx.client("dynamodb", region=region)
        arn = _make_table(ctx, f"{tok}-{region}-a", region=region)["TableArn"]
        _make_table(ctx, f"{tok}-{region}-b", region=region)
        _put_policy(ddb, arn, _doc(ctx, arn, ["dynamodb:GetItem", "dynamodb:PutItem"]))
        want[region] = [f"{tok}-{region}-a"]

    def aws(*argv):
        return subprocess.run(["aws", "dynamodb", *argv, "--output", "text"],
                              env=ctx.subprocess_env(), capture_output=True, text=True,
                              timeout=120)

    cli: dict[str, list[str]] = {}
    sdk: dict[str, list[str]] = {}
    for region in regions:
        listed = aws("list-tables", "--region", region, "--query", "TableNames[]")
        assert listed.returncode == 0, f"[{region}] list-tables failed: {listed.stderr[-400:]!r}"
        names = sorted(n for n in listed.stdout.split() if n.startswith(tok))
        assert names == [f"{tok}-{region}-a", f"{tok}-{region}-b"], (
            f"[{region}] the CLI listed {names!r} under {tok!r}"
        )
        hits = []
        for name in names:
            desc = aws("describe-table", "--region", region, "--table-name", name,
                       "--query", "Table.TableArn")
            assert desc.returncode == 0, f"describe-table {name} failed: {desc.stderr[-400:]!r}"
            arn = desc.stdout.strip()
            pol = aws("get-resource-policy", "--region", region, "--resource-arn", arn,
                      "--query", "Policy")
            if pol.returncode == 0:
                assert json.loads(pol.stdout)["Statement"][0]["Resource"] == arn, (
                    f"the CLI served a policy for {arn!r} naming another resource: {pol.stdout!r}"
                )
                hits.append(name)
            else:
                assert "PolicyNotFoundException" in pol.stderr, (
                    f"[{region}] get-resource-policy on {name!r} failed for a reason other than "
                    f"PolicyNotFoundException: {pol.stderr[-400:]!r}"
                )
        cli[region] = hits
        ddb = ctx.client("dynamodb", region=region)
        sdk[region] = [n for n in names if isinstance(_get_policy_or_code(
            ddb, ddb.describe_table(TableName=n)["Table"]["TableArn"]), dict)]

    assert cli == want, f"the CLI derivation is {cli!r}, expected {want!r}"
    assert sdk == cli, f"the SDK derivation {sdk!r} disagrees with the CLI's {cli!r}"


#: A fixed partner region to pair with ctx.region, so the derivation is asserted across two
#: regional endpoints every run (us-east-1 when the account is elsewhere, us-west-2 otherwise).
_TASK_REGIONS = ("us-east-1", "us-west-2")


def _other_region(region: str) -> str:
    return next(r for r in _TASK_REGIONS if r != region)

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
