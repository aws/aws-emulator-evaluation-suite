"""deny-all-dynamodb-on-resource-tag-warned-list-tables-escapes-split-deny-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deny-all-dynamodb-on-resource-tag-warned-list-tables-escapes-split-deny-rejected"
GROUP = "overly_permissive"
SERVICES = ["accessanalyzer", "dynamodb", "iam", "sts"]

_LOCK_KEY = "sim2real-lock"
_NOT_YET = {"AccessDenied", "AccessDeniedException", "InvalidClientTokenId",
            "UnrecognizedClientException"}


def _gone_ok(undo, *missing: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` from the ClientError ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be denied, it returned {out!r}")


def _once_iam_settles(call, what: str):
    """Run ``call``, retrying at most ten times with backoff while new IAM state propagates."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"{what} never ran")


def _identity_findings(aa, statements: list) -> list[tuple[str, str, str]]:
    doc = json.dumps({"Version": "2012-10-17", "Statement": statements})
    found = []
    for page in aa.get_paginator("validate_policy").paginate(
            policyType="IDENTITY_POLICY", policyDocument=doc):
        found += [(f["findingType"], f["issueCode"], f["findingDetails"]) for f in page["findings"]]
    return found


def _assumed(ctx, iam, sts, role: str, statements: list):
    """A DynamoDB client acting as new role ``role`` whose only inline policy is ``statements``."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="lock-access", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="lock-access"), "NoSuchEntity"))
    session = _once_iam_settles(
        lambda: sts.assume_role(RoleArn=arn, RoleSessionName="locker", DurationSeconds=900),
        f"assuming {role}")
    keys = session["Credentials"]
    client = ctx.client("dynamodb", creds={"aws_access_key_id": keys["AccessKeyId"],
                                           "aws_secret_access_key": keys["SecretAccessKey"],
                                           "aws_session_token": keys["SessionToken"]})
    return client, session["AssumedRoleUser"]["Arn"]


def _names(client) -> set[str]:
    return {n for page in client.get_paginator("list_tables").paginate() for n in page["TableNames"]}


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A Deny on dynamodb:* conditioned on aws:ResourceTag draws Access Analyzer's unsupported-tag-key
    warning: it denies GetItem on the tagged table yet ListTables escapes it, while the split the
    warning recommends, ListTables denied without the condition, draws no finding and denies it.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/attribute-based-access-control.html
    """
    aa = ctx.client("accessanalyzer")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    tables = {}
    for label, extra in (("locked", [{"Key": _LOCK_KEY, "Value": "on"}]), ("open", [])):
        name = ctx.unique_name(f"sim2real-xsvc-tagdeny-{label}-")
        ddb.create_table(
            TableName=name, BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
            Tags=[{"Key": "sim2real", "Value": CHECK}, *extra],
        )
        ctx.on_cleanup(_gone_ok(lambda n=name: _drop_table(ddb, n), "ResourceNotFoundException"))
        tables[label] = name
    for name in tables.values():
        ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
        ddb.put_item(TableName=name, Item={"pk": {"S": "row-1"}, "owner": {"S": name}})
    arns = {k: ddb.describe_table(TableName=v)["Table"]["TableArn"] for k, v in tables.items()}

    allow = [{"Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:DescribeTable"],
              "Resource": sorted(arns.values())},
             {"Effect": "Allow", "Action": "dynamodb:ListTables", "Resource": "*"}]
    tagged = {"StringEquals": {f"aws:ResourceTag/{_LOCK_KEY}": "on"}}
    broad = allow + [{"Effect": "Deny", "Action": "dynamodb:*", "Resource": "*",
                      "Condition": tagged}]
    split = allow + [{"Effect": "Deny", "Action": ["dynamodb:GetItem", "dynamodb:DescribeTable"],
                      "Resource": "*", "Condition": tagged},
                     {"Effect": "Deny", "Action": "dynamodb:ListTables", "Resource": "*"}]

    warned = _identity_findings(aa, broad)
    assert warned == [(
        "SECURITY_WARNING", "DENY_WITH_UNSUPPORTED_TAG_CONDITION_KEY_FOR_SERVICE",
        f"Using the effect Deny with the condition key aws:ResourceTag/{_LOCK_KEY} and actions for "
        "services with the following prefixes can be overly permissive: dynamodb. The actions for "
        "the listed services are not denied by this statement. We recommend that you move these "
        "actions to a different statement without this condition key.",
    )], f"a tag-conditioned Deny on dynamodb:* should draw exactly that warning; got {warned!r}"
    quiet = _identity_findings(aa, split)
    assert quiet == [], f"the split Deny drew findings {quiet!r}"

    wide, wide_arn = _assumed(ctx, iam, sts, ctx.unique_name("sim2real-xsvc-tgd-w-")[:64], broad)
    narrow, narrow_arn = _assumed(ctx, iam, sts, ctx.unique_name("sim2real-xsvc-tgd-s-")[:64], split)

    def read(client, label: str):
        return client.get_item(TableName=tables[label], Key={"pk": {"S": "row-1"}},
                               ConsistentRead=True)

    for client, who in ((wide, wide_arn), (narrow, narrow_arn)):
        served = _once_iam_settles(lambda c=client: read(c, "open"), "GetItem on the untagged table")
        assert served["Item"]["owner"] == {"S": tables["open"]}, (
            f"the untagged table should serve its row; got {served.get('Item')!r}")
        denied = _refusal(lambda c=client: read(c, "locked"))
        assert denied == (
            "AccessDeniedException",
            f"User: {who} is not authorized to perform: dynamodb:GetItem on resource: "
            f"{arns['locked']} with an explicit deny in an identity-based policy",
        ), f"the tag-conditioned Deny should refuse GetItem on the tagged table; got {denied!r}"

    listed = _names(wide)
    assert set(tables.values()) <= listed, (
        f"ListTables should escape the tag-conditioned Deny and list both tables; it listed "
        f"{len(listed)} names, own present: {sorted(set(tables.values()) & listed)!r}")

    refused = _refusal(lambda: narrow.list_tables())
    assert refused == (
        "AccessDeniedException",
        f"User: {narrow_arn} is not authorized to perform: dynamodb:ListTables on resource: "
        f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/* with an explicit deny in an "
        f"identity-based policy",
    ), f"the unconditioned ListTables Deny should refuse it; got {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
