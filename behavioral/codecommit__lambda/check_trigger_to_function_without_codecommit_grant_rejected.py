"""trigger-to-function-without-codecommit-grant-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trigger-to-function-without-codecommit-grant-rejected"
GROUP = "repository-triggers"
SERVICES = ["codecommit", "lambda"]

_HANDLER = '''
def handler(event, context):
    return {"records": len(event.get("Records") or [])}
'''


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("target.py", source)
    return buf.getvalue()


def _role(ctx, iam):
    name = ctx.unique_name("sim2real-xsvc-ccgr-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    basic = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=basic)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=basic),
                             "NoSuchEntity"))
    return arn


def _function(ctx, lam, logs, role_arn, name):
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="target.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda; nothing else is retried.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _grant(ctx, lam, fn, repo_arn):
    sid = "codecommit-trigger"
    lam.add_permission(
        FunctionName=fn, StatementId=sid, Action="lambda:InvokeFunction",
        Principal="codecommit.amazonaws.com", SourceArn=repo_arn, SourceAccount=ctx.account,
    )
    ctx.on_cleanup(_teardown(lambda: lam.remove_permission(FunctionName=fn, StatementId=sid),
                             "ResourceNotFoundException"))


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data",
                "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A repository trigger can reach a Lambda function only when the function's resource policy
    lets CodeCommit invoke it: TestRepositoryTriggers fails the ungranted target while its granted
    twin succeeds, and the same trigger succeeds once the grant is added.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-notify-lambda.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    cc = ctx.client("codecommit")
    role_arn = _role(ctx, iam)
    granted = ctx.unique_name("sim2real-xsvc-ccgr-ok-")
    withheld = ctx.unique_name("sim2real-xsvc-ccgr-no-")
    granted_arn = _function(ctx, lam, logs, role_arn, granted)
    withheld_arn = _function(ctx, lam, logs, role_arn, withheld)

    repo = ctx.unique_name("sim2real-xsvc-ccgr-repo-")
    meta = cc.create_repository(repositoryName=repo, tags={"sim2real": CHECK})["repositoryMetadata"]
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))
    _grant(ctx, lam, granted, meta["Arn"])

    triggers = [
        {"name": "granted", "destinationArn": granted_arn, "events": ["all"], "branches": []},
        {"name": "withheld", "destinationArn": withheld_arn, "events": ["all"], "branches": []},
    ]
    cc.put_repository_triggers(repositoryName=repo, triggers=triggers)
    stored = sorted(t["name"] for t in cc.get_repository_triggers(repositoryName=repo)["triggers"])
    assert stored == ["granted", "withheld"], f"stored triggers are {stored!r}"

    tested = cc.test_repository_triggers(repositoryName=repo, triggers=triggers)
    assert tested["successfulExecutions"] == ["granted"], (
        f"the granted twin did not succeed: {tested!r}"
    )
    failed = [(f.get("trigger"), f.get("failureMessage")) for f in tested["failedExecutions"]]
    refusal = ("AWS CodeCommit does not have access to the destination, the destination's KMS "
               "key or the destination does not exist.")
    assert failed == [("withheld", refusal)], f"the ungranted target's failure was {failed!r}"
    policy = None
    try:
        lam.get_policy(FunctionName=withheld)
    except ClientError as exc:
        policy = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    assert policy == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"the ungranted function's GetPolicy answered {policy!r} instead of no policy"
    )

    _grant(ctx, lam, withheld, meta["Arn"])
    retested = None
    for attempt in range(8):
        retested = cc.test_repository_triggers(repositoryName=repo, triggers=triggers)
        if retested["failedExecutions"] == []:
            break
        time.sleep(min(2 ** attempt, 8))
    assert sorted(retested["successfulExecutions"]) == ["granted", "withheld"] and (
        retested["failedExecutions"] == []
    ), f"after the grant both targets should succeed: {retested!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
