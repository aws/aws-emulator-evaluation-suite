"""delete-repository-leaves-trigger-target-function-in-place."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-repository-leaves-trigger-target-function-in-place"
GROUP = "repository-triggers"
SERVICES = ["codecommit", "lambda"]

_HANDLER = '''
import json

def handler(event, context):
    records = event.get("Records") or []
    return {"records": len(records), "probe": event.get("probe")}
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


def _code_of(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("target.py", source)
    return buf.getvalue()


def _make_function(ctx, iam, lam, logs):
    role = ctx.unique_name("sim2real-xsvc-ccdel-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    basic = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=role, PolicyArn=basic)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=basic),
                             "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-ccdel-fn-")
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
    return name, arn


def _create_repo(ctx, cc, name):
    meta = cc.create_repository(repositoryName=name, tags={"sim2real": CHECK})["repositoryMetadata"]
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=name),
                             "RepositoryDoesNotExistException"))
    return meta


@tags("axis:happy-path", "cap:c3", "concern:negative-classes", "dp:api", "plane:control",
      "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """Deleting a repository whose trigger targets a Lambda function removes the repository and
    its triggers but not the function: it still exists, invokes and keeps CodeCommit's grant, and
    a repository recreated under the same name starts with no triggers.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_DeleteRepository.html
    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-notify-lambda.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    cc = ctx.client("codecommit")
    fn, fn_arn = _make_function(ctx, iam, lam, logs)

    repo = ctx.unique_name("sim2real-xsvc-ccdel-repo-")
    meta = _create_repo(ctx, cc, repo)
    sid = "codecommit-trigger"
    lam.add_permission(
        FunctionName=fn, StatementId=sid, Action="lambda:InvokeFunction",
        Principal="codecommit.amazonaws.com", SourceArn=meta["Arn"], SourceAccount=ctx.account,
    )
    ctx.on_cleanup(_teardown(lambda: lam.remove_permission(FunctionName=fn, StatementId=sid),
                             "ResourceNotFoundException"))

    trigger = {"name": "to-function", "destinationArn": fn_arn, "events": ["all"], "branches": []}
    cc.put_repository_triggers(repositoryName=repo, triggers=[trigger])
    tested = cc.test_repository_triggers(repositoryName=repo, triggers=[trigger])
    assert tested["successfulExecutions"] == ["to-function"] and tested["failedExecutions"] == [], (
        f"the trigger never reached the function before the delete: {tested!r}"
    )

    deleted = cc.delete_repository(repositoryName=repo)
    assert deleted.get("repositoryId") == meta["repositoryId"], (
        f"DeleteRepository answered repositoryId shape {type(deleted.get('repositoryId')).__name__}"
        " that is not the deleted repository's id"
    )
    got = _code_of(lambda: cc.get_repository_triggers(repositoryName=repo))
    assert got == ("RepositoryDoesNotExistException", f"{repo} for {ctx.account}"), (
        f"reading triggers of the deleted repository gave {got[0]!r} with message shape "
        f"{got[1].replace(ctx.account, '<account>') if got[1] else got[1]!r}"
    )

    conf = lam.get_function(FunctionName=fn)["Configuration"]
    assert conf["FunctionArn"] == fn_arn and conf["State"] == "Active", (
        f"the trigger's function did not survive the delete: state {conf.get('State')!r}"
    )
    out = lam.invoke(FunctionName=fn, Payload=json.dumps({"probe": repo}).encode())
    body = json.loads(out["Payload"].read())
    assert out.get("FunctionError") is None and body == {"records": 0, "probe": repo}, (
        f"the surviving function no longer runs: {out.get('FunctionError')!r} {body!r}"
    )
    statements = json.loads(lam.get_policy(FunctionName=fn)["Policy"])["Statement"]
    grant = [s for s in statements if s.get("Sid") == sid]
    assert len(grant) == 1 and grant[0]["Principal"] == {"Service": "codecommit.amazonaws.com"}, (
        f"the function's CodeCommit grant changed with the repository delete: {grant!r}"
    )

    again = _create_repo(ctx, cc, repo)
    assert again["repositoryId"] != meta["repositoryId"], (
        "the recreated repository reused the deleted repository's id"
    )
    fresh = cc.get_repository_triggers(repositoryName=repo)["triggers"]
    assert fresh == [], f"a repository recreated under the same name inherited triggers {fresh!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
