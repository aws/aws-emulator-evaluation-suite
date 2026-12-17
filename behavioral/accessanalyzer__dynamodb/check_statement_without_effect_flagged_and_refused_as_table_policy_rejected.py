"""statement-without-effect-flagged-and-refused-as-table-policy-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "statement-without-effect-flagged-and-refused-as-table-policy-rejected"
GROUP = "policy-validation"
SERVICES = ["accessanalyzer", "dynamodb"]

_EFFECT_ADVICE = "Add an Effect element to the policy statement with a value of Allow or Deny."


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
    raise AssertionError(f"the call was expected to be refused, it returned {out!r}")


def _findings(aa, document: str) -> list[tuple[str, str, str]]:
    """Every finding Access Analyzer reports for ``document`` as a DynamoDB table policy."""
    found = []
    pages = aa.get_paginator("validate_policy").paginate(
        policyType="RESOURCE_POLICY", validatePolicyResourceType="AWS::DynamoDB::Table",
        policyDocument=document)
    for page in pages:
        found += [(f["findingType"], f["issueCode"], f["findingDetails"]) for f in page["findings"]]
    return found


def _held_policy(ddb, arn: str, revision: str, budget_s: float = 120.0) -> dict:
    """GetResourcePolicy once the put with ``revision`` is readable; raises past ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            held = ddb.get_resource_policy(ResourceArn=arn)
            if held["RevisionId"] == revision:
                return held
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PolicyNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the attached policy revision was not readable in {budget_s}s")
        time.sleep(2)


def _drop_table(ddb, name: str) -> None:
    """Delete ``name``, waiting out a policy update DynamoDB still applies, then wait until gone."""
    pause = 2.0
    for attempt in range(10):
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A table policy statement with no Effect draws Access Analyzer's MISSING_EFFECT error and
    DynamoDB refuses to attach it, leaving the table without a policy; the same statement with
    Effect Allow draws no finding and attaches.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/access-control-resource-based.html
    """
    aa = ctx.client("accessanalyzer")
    ddb = ctx.client("dynamodb")

    table = ctx.unique_name("sim2real-xsvc-noeff-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    grant = {"Sid": "OwnAccountReads", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "dynamodb:GetItem", "Resource": table_arn}
    no_effect = json.dumps({"Version": "2012-10-17", "Statement": [grant]})
    with_effect = json.dumps({"Version": "2012-10-17", "Statement": [{**grant, "Effect": "Allow"}]})

    flagged = _findings(aa, no_effect)
    assert flagged == [("ERROR", "MISSING_EFFECT", _EFFECT_ADVICE)], (
        f"a statement without Effect should draw exactly the MISSING_EFFECT error; got {flagged!r}")
    clean = _findings(aa, with_effect)
    assert clean == [], f"the same statement with Effect Allow drew findings {clean!r}"

    got = _refusal(lambda: ddb.put_resource_policy(ResourceArn=table_arn, Policy=no_effect))
    assert got == ("ValidationException", "One or more parameter values were invalid: "
                   "Invalid policy document: Missing required field Effect"), (
        f"attaching a statement without Effect should be refused; got {got!r}")

    absent = _refusal(lambda: ddb.get_resource_policy(ResourceArn=table_arn))
    assert absent == ("PolicyNotFoundException",
                      f"Resource-based policy not found for the provided ResourceArn: {table_arn}"), (
        f"the refused policy must not have been attached; reading it gave {absent!r}")

    revision = ddb.put_resource_policy(ResourceArn=table_arn, Policy=with_effect)["RevisionId"]
    held = _held_policy(ddb, table_arn, revision)
    statements = json.loads(held["Policy"])["Statement"]
    assert [(s.get("Effect"), s.get("Action"), s.get("Resource")) for s in statements] == [
        ("Allow", "dynamodb:GetItem", table_arn)], (
        f"the table should hold the one Allow statement; it holds {statements!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
