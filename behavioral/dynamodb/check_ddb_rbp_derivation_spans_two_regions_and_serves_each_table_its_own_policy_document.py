"""ddb-rbp-derivation-spans-two-regions-and-serves-each-table-its-own-policy-document."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ddb-rbp-derivation-spans-two-regions-and-serves-each-table-its-own-policy-document"
GROUP = "resource-policy-derivation"
SERVICES = ["dynamodb"]

#: A fixed partner region to pair with ctx.region, so the derivation is asserted across two
#: regional endpoints every run (us-east-1 when the account is elsewhere, us-west-2 otherwise).
_TASK_REGIONS = ("us-east-1", "us-west-2")

#: A resource-policy put is ASYNCHRONOUS on real AWS: GetResourcePolicy answers
#: PolicyNotFoundException for about 2 s after the put returns a RevisionId, and a further put on
#: the same table answers ResourceInUseException for about 15 s (measured, us-west-2). Every wait
#: below polls the condition within this bound.
_SETTLE_DEADLINE_S = 180


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deriving which tables carry a resource-based policy keeps every qualifying table in a
    region, each served with its own document, not just the first one found.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/access-control-resource-based.html
    """
    regions = (ctx.region, _other_region(ctx.region))
    tok = ctx.unique_name("sim2real-rbp-drv-")
    want: dict[str, list[str]] = {}
    plain: dict[str, list[str]] = {}
    docs: dict[str, str] = {}

    for region in regions:
        ddb = ctx.client("dynamodb", region=region)
        with_a = f"{tok}-{region}-a"
        with_b = f"{tok}-{region}-b"
        without = f"{tok}-{region}-c"
        arn_a = _make_table(ctx, region, with_a)
        arn_b = _make_table(ctx, region, with_b)
        _make_table(ctx, region, without)
        doc_a = _policy(ctx, arn_a, ["dynamodb:GetItem", "dynamodb:PutItem"])
        doc_b = _policy(ctx, arn_b, ["dynamodb:Query", "dynamodb:Scan", "dynamodb:DescribeTable"])
        _put_policy(ddb, arn_a, doc_a)
        _put_policy(ddb, arn_b, doc_b)
        want[region] = sorted([with_a, with_b])
        plain[region] = [without]
        docs[f"{region}/{with_a}"] = doc_a
        docs[f"{region}/{with_b}"] = doc_b

    # The derivation a client runs: list -> describe -> get-resource-policy, scoped to this run's
    # token so a sibling lease's tables cannot change the answer.
    derived: dict[str, list[str]] = {}
    served: dict[str, str] = {}
    for region in regions:
        ddb = ctx.client("dynamodb", region=region)
        names = _list_tables(ddb, tok)
        assert sorted(names) == sorted(want[region] + plain[region]), (
            f"[{region}] ListTables under {tok!r} returned {sorted(names)!r}, expected the three "
            f"tables this check created there: {sorted(want[region] + plain[region])!r}"
        )
        hits = []
        for name in names:
            arn = ddb.describe_table(TableName=name)["Table"]["TableArn"]
            assert f":{region}:" in arn and arn.endswith(f":table/{name}"), (
                f"[{region}] DescribeTable({name!r}) reported TableArn {arn!r}, which does not "
                f"name the region it was asked in"
            )
            got = _get_policy_or_code(ddb, arn)
            key = f"{region}/{name}"
            if isinstance(got, dict):
                hits.append(name)
                served[key] = got["Policy"]
            else:
                want_err = ("PolicyNotFoundException",
                            f"Resource-based policy not found for the provided ResourceArn: {arn}")
                assert got == want_err, (
                    f"[{region}] GetResourcePolicy on the policy-less table {name!r} answered "
                    f"{got!r}, expected {want_err!r}"
                )
        derived[region] = sorted(hits)

    assert derived == want, (
        f"the tables derived as carrying a resource-based policy are {derived!r}, expected "
        f"exactly {want!r} -- every policy-bearing table in a region, never the policy-less one"
    )
    for key, doc in docs.items():
        assert _canon(json.loads(served[key])) == _canon(json.loads(doc)), (
            f"{key} derived with policy document {served[key]!r}, expected its own "
            f"{doc!r} -- not a sibling table's"
        )


def _other_region(region: str) -> str:
    return next(r for r in _TASK_REGIONS if r != region)


def _policy(ctx, arn: str, actions: list[str]) -> str:
    """A one-statement policy (one Allow, one principal, the item actions, the table)."""
    partition = arn.split(":")[1]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": actions,
            "Resource": arn,
        }],
    })


def _make_table(ctx, region: str, name: str) -> str:
    """An on-demand table, ACTIVE, with its delete registered before anything else can fail."""
    ddb = ctx.client("dynamodb", region=region)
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
    return ddb.describe_table(TableName=name)["Table"]["TableArn"]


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


def _put_policy(ddb, arn: str, policy: str, **kwargs) -> str:
    """PutResourcePolicy, retried while a previous update is pending, then polled until GET serves
    the returned revision. Returns that RevisionId."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _SETTLE_DEADLINE_S
    while True:
        try:
            rev = ddb.put_resource_policy(ResourceArn=arn, Policy=policy, **kwargs)["RevisionId"]
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "ResourceInUseException"
                    or time.monotonic() >= deadline):
                raise
        time.sleep(2)
    last = None
    while time.monotonic() < deadline:
        last = _get_policy_or_code(ddb, arn)
        if isinstance(last, dict) and last["RevisionId"] == rev:
            return rev
        time.sleep(1)
    raise AssertionError(
        f"PutResourcePolicy on {arn} returned revision {rev!r} but GetResourcePolicy never "
        f"served it within {_SETTLE_DEADLINE_S}s; last answer {last!r}"
    )


def _get_policy_or_code(ddb, arn: str):
    """GetResourcePolicy's {Policy, RevisionId}, or the (code, message) it raised."""
    from botocore.exceptions import ClientError

    try:
        resp = ddb.get_resource_policy(ResourceArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return {"Policy": resp["Policy"], "RevisionId": resp["RevisionId"]}


def _canon(doc: dict) -> dict:
    """A policy document with every list-or-scalar field as a sorted list.

    AWS re-serialises the stored document (a one-element list may come back as a string), so the
    comparison is over meaning, never over bytes.
    """
    def as_list(v):
        return sorted(v) if isinstance(v, list) else [v]

    out = {k: v for k, v in doc.items() if k != "Statement"}
    stmts = doc["Statement"] if isinstance(doc["Statement"], list) else [doc["Statement"]]
    canon = []
    for s in stmts:
        c = dict(s)
        for key in ("Action", "Resource"):
            if key in c:
                c[key] = as_list(c[key])
        if isinstance(c.get("Principal"), dict):
            c["Principal"] = {k: as_list(v) for k, v in c["Principal"].items()}
        canon.append(c)
    out["Statement"] = sorted(canon, key=lambda s: json.dumps(s, sort_keys=True))
    return out


def _list_tables(ddb, prefix: str) -> list[str]:
    """Every table name under prefix, paginated: the account is shared, so page one is not the answer."""
    names: list[str] = []
    for page in ddb.get_paginator("list_tables").paginate():
        names.extend(n for n in page.get("TableNames", []) if n.startswith(prefix))
    return names


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
