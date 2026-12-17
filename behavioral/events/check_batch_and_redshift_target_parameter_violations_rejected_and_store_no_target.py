"""batch-and-redshift-target-parameter-violations-rejected-and-store-no-target."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-and-redshift-target-parameter-violations-rejected-and-store-no-target"
GROUP = "targets"
SERVICES = ["events"]

_PATTERN = json.dumps({"source": ["com.example.orders"], "detail-type": ["OrderShipped"]})


def _refusal(fn):
    """``(code, message, http status)`` of the ClientError ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"PutTargets was expected to be refused but returned {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _targets(events, rule: str) -> dict:
    """Every target stored on ``rule``, keyed by target Id."""
    pages = events.get_paginator("list_targets_by_rule").paginate(Rule=rule)
    return {t["Id"]: t for page in pages for t in page["Targets"]}


def _until_ids(ctx, events, rule: str, want: set) -> dict:
    """Poll ListTargetsByRule until its Id set equals ``want``; raise with the last set otherwise."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(15.0, min(60.0, (left or 60.0) - 30.0))
    while True:
        stored = _targets(events, rule)
        if set(stored) == want:
            return stored
        if time.monotonic() > deadline:
            raise AssertionError(f"rule targets are {sorted(stored)!r}, expected {sorted(want)!r}")
        time.sleep(1)


def _remove_all(events, rule: str) -> None:
    ids = sorted(_targets(events, rule))
    if ids:
        out = events.remove_targets(Rule=rule, Ids=ids)
        assert out["FailedEntryCount"] == 0, f"RemoveTargets failed: {out['FailedEntries']!r}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutTargets refuses Batch array size 1, 11 retry attempts, Sql with Sqls and DbUser with
    SecretManagerArn (ValidationException, 400), stores none, and accepts each legal neighbour, which
    ListTargetsByRule returns whole as sent (an omitted Redshift WithEvent reads back false).
    """
    events = ctx.client("events")
    iam = ctx.client("iam")
    region, account = ctx.region, ctx.account

    role = ctx.unique_name("sim2real-evt-tgtrole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    )

    queue_arn = f"arn:aws:batch:{region}:{account}:job-queue/{ctx.unique_name('sim2real-jq-')}"
    cluster_arn = f"arn:aws:redshift:{region}:{account}:cluster:{ctx.unique_name('sim2real-rs-')}"
    secret_arn = (f"arn:aws:secretsmanager:{region}:{account}:secret:"
                  f"{ctx.unique_name('sim2real-db-')}-AbCdEf")
    iam.put_role_policy(
        RoleName=role, PolicyName="invoke-targets",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "batch:SubmitJob", "Resource": "*"},
                {"Effect": "Allow", "Action": ["redshift-data:ExecuteStatement",
                                               "redshift-data:BatchExecuteStatement",
                                               "redshift:GetClusterCredentials"],
                 "Resource": "*"},
                {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
                 "Resource": secret_arn},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="invoke-targets"), "NoSuchEntity"))

    rule = ctx.unique_name("sim2real-evt-params-")
    rule_arn = events.put_rule(
        Name=rule, EventPattern=_PATTERN, State="DISABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: _remove_all(events, rule), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:events:{region}:{account}:rule/{re.escape(rule)}",
                        rule_arn), f"PutRule returned an ARN of unexpected shape: {rule_arn!r}"
    described = events.describe_rule(Name=rule)
    assert described["State"] == "DISABLED", f"the rule state is {described['State']!r}"

    job_def = ctx.unique_name("sim2real-jd-")

    def batch(target_id: str, **extra) -> dict:
        params = {"JobDefinition": job_def, "JobName": "nightly-report", **extra}
        return {"Id": target_id, "Arn": queue_arn, "RoleArn": role_arn, "BatchParameters": params}

    def redshift(target_id: str, **data) -> dict:
        return {"Id": target_id, "Arn": cluster_arn, "RoleArn": role_arn,
                "RedshiftDataParameters": {"Database": "dev", **data}}

    def as_stored(target: dict) -> dict:
        """``target`` as ListTargetsByRule returns it: an omitted WithEvent reads back false."""
        if "RedshiftDataParameters" not in target:
            return target
        return {**target, "RedshiftDataParameters": {"WithEvent": False,
                                                     **target["RedshiftDataParameters"]}}

    cases = [
        (
            batch("array-size", ArrayProperties={"Size": 1}),
            "Parameter ArrayProperties is not valid. Reason: Size must be in between 2 and 10000.",
            batch("array-size", ArrayProperties={"Size": 2}),
        ),
        (
            batch("retry-attempts", RetryStrategy={"Attempts": 11}),
            "Parameter RetryStrategy is not valid. Reason: Attempts must be in between 1 and 10.",
            batch("retry-attempts", RetryStrategy={"Attempts": 10}),
        ),
        (
            redshift("sql-and-sqls", DbUser="report_user", Sql="select 1",
                     Sqls=["select 1", "select 2"]),
            "Parameter(s) not valid for target sql-and-sqls. Reason: Either "
            "RedshiftDataParameters.sql or RedshiftDataParameters.sqls need to be provided, "
            "but not both",
            redshift("sql-and-sqls", DbUser="report_user", Sql="select 1"),
        ),
        (
            redshift("user-and-secret", DbUser="report_user", SecretManagerArn=secret_arn,
                     Sql="select 1"),
            "Parameter(s) not valid for target user-and-secret. Reason: Either "
            "RedshiftDataParameters.dBUser or RedshiftDataParameters.secretsManagerArn "
            "could be provided, but not both",
            redshift("user-and-secret", SecretManagerArn=secret_arn, Sql="select 1"),
        ),
    ]

    accepted: set = set()
    for refused, message, neighbour in cases:
        tid = refused["Id"]
        got = _refusal(lambda r=refused: events.put_targets(Rule=rule, Targets=[r]))
        assert got == ("ValidationException", message, 400), (
            f"target {tid!r}: expected ValidationException/400 {message!r}, got {got!r}"
        )
        stored = _targets(events, rule)
        assert tid not in stored, f"the refused target {tid!r} was stored: {stored.get(tid)!r}"

        out = events.put_targets(Rule=rule, Targets=[neighbour])
        assert out["FailedEntryCount"] == 0 and not out.get("FailedEntries"), (
            f"the legal neighbour of {tid!r} was not accepted: {out!r}"
        )
        accepted.add(tid)
        stored = _until_ids(ctx, events, rule, accepted)
        assert stored[tid] == as_stored(neighbour), (
            f"target {tid!r} stored {stored[tid]!r}, expected {as_stored(neighbour)!r}"
        )

    final = _until_ids(ctx, events, rule, accepted)
    for _, _, neighbour in cases:
        assert final[neighbour["Id"]] == as_stored(neighbour), (
            f"target {neighbour['Id']!r} changed after later PutTargets: {final[neighbour['Id']]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
