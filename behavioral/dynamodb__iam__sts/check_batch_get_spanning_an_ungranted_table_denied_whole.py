"""batch-get-spanning-an-ungranted-table-denied-whole."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-spanning-an-ungranted-table-denied-whole"
GROUP = "identity-policy-enforcement"
SERVICES = ["dynamodb", "iam", "sts"]

READS = ["dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan"]
POLICY = "batch-reader"
TAG = [{"Key": "sim2real", "Value": "batch-get-ungranted-table"}]


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, shortened to the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _masked(msg: str, parts: dict[str, str]) -> str:
    """msg with each run-specific value replaced by its placeholder, in the order given."""
    for value, placeholder in parts.items():
        msg = msg.replace(value, placeholder)
    return msg


def _while_denied(fn, budget_s: float, what: str):
    """fn() retried while an IAM change propagates: at most 10 tries, backing off."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDenied", "AccessDeniedException") or attempt == 9:
                raise
            if time.monotonic() + pause > deadline:
                raise AssertionError(f"{what} still refused with {code} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"{what} never succeeded")


def _new_table(ctx, ddb, name: str) -> str:
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}], Tags=TAG)
    return f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{name}"


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _drop_role(iam, role: str, policy: str) -> None:
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A BatchGetItem naming a granted table and a table the role's policy omits is denied as a
    whole, while a twin role whose policy names both tables reads both in that same call.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/read-only-permissions-on-table-items.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    granted = ctx.unique_name("sim2real-xsvc-bg-in-")
    other = ctx.unique_name("sim2real-xsvc-bg-out-")

    granted_arn = _new_table(ctx, ddb, granted)
    ctx.on_cleanup(lambda: _drop_table(ddb, granted))
    other_arn = _new_table(ctx, ddb, other)
    ctx.on_cleanup(lambda: _drop_table(ddb, other))
    for name in (granted, other):
        ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
        ddb.put_item(TableName=name, Item={"id": {"S": "k1"}, "src": {"S": name}})

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    roles = {}
    for label, resources in (("narrow", [granted_arn]), ("wide", [granted_arn, other_arn])):
        name = ctx.unique_name(f"sim2real-xsvc-bg-{label}-")
        iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=TAG)
        ctx.on_cleanup(lambda n=name: _drop_role(iam, n, POLICY))
        doc = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": READS, "Resource": resources}]}
        iam.put_role_policy(RoleName=name, PolicyName=POLICY, PolicyDocument=json.dumps(doc))
        roles[label] = f"arn:aws:iam::{ctx.account}:role/{name}"

    def session(label: str):
        assumed = _while_denied(
            lambda: sts.assume_role(RoleArn=roles[label], RoleSessionName=f"batch-{label}"),
            _budget_s(ctx, 120.0), f"AssumeRole on the {label} role")
        creds = assumed["Credentials"]
        client = ctx.client("dynamodb", creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"]})
        return client, assumed["AssumedRoleUser"]["Arn"]

    narrow, principal = session("narrow")
    wide, _ = session("wide")
    key = [{"id": {"S": "k1"}}]
    both = {granted: {"Keys": key, "ConsistentRead": True},
            other: {"Keys": key, "ConsistentRead": True}}

    alone = _while_denied(
        lambda: narrow.batch_get_item(RequestItems={granted: {"Keys": key, "ConsistentRead": True}}),
        _budget_s(ctx, 150.0), "BatchGetItem on the granted table")
    srcs = [i["src"]["S"] for i in alone["Responses"].get(granted, [])]
    assert srcs == [granted], f"BatchGetItem on the granted table alone returned {srcs!r}"

    widened = _while_denied(
        lambda: wide.batch_get_item(RequestItems=both),
        _budget_s(ctx, 150.0), "BatchGetItem across both tables through the role granted both")
    got = {t: sorted(i["src"]["S"] for i in items) for t, items in widened["Responses"].items()}
    assert got == {granted: [granted], other: [other]} and not widened.get("UnprocessedKeys"), (
        f"BatchGetItem across both tables through the role granted both returned {got!r}, "
        f"unprocessed {widened.get('UnprocessedKeys')!r}")

    code, msg = _refusal(lambda: narrow.batch_get_item(RequestItems=both))
    ids = {principal: "<session>", other_arn: "<ungranted table>"}
    masked = _masked(msg, ids)
    want = ("User: <session> is not authorized to perform: dynamodb:BatchGetItem on resource: "
            "<ungranted table> because no identity-based policy allows the dynamodb:BatchGetItem "
            "action")
    assert (code, masked) == ("AccessDeniedException", want), (
        f"BatchGetItem spanning the ungranted table gave {code} {masked!r} (session and table "
        f"ARNs masked), expected AccessDeniedException {want!r}")

    code, msg = _refusal(lambda: narrow.get_item(TableName=other, Key=key[0], ConsistentRead=True))
    masked = _masked(msg, ids)
    want_get = ("User: <session> is not authorized to perform: dynamodb:GetItem on resource: "
                "<ungranted table> because no identity-based policy allows the dynamodb:GetItem "
                "action")
    assert (code, masked) == ("AccessDeniedException", want_get), (
        f"GetItem on the ungranted table gave {code} {masked!r} (session and table ARNs masked), "
        f"expected AccessDeniedException {want_get!r}")

    again = narrow.batch_get_item(RequestItems={granted: {"Keys": key, "ConsistentRead": True}})
    srcs = [i["src"]["S"] for i in again["Responses"].get(granted, [])]
    assert srcs == [granted], (
        f"after the refused batch, the granted table alone still reads back as {srcs!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
