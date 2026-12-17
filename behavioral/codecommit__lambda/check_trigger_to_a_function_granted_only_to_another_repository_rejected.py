"""trigger-to-a-function-granted-only-to-another-repository-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trigger-to-a-function-granted-only-to-another-repository-rejected"
GROUP = "triggers"
SERVICES = ["codecommit", "lambda"]

# The function records each delivered record as tags on itself, keyed by trigger name, so what
# CodeCommit sent is read back through Lambda's own ListTags.
_RECORDER = '''
import time

import boto3
from botocore.exceptions import ClientError

_lambda = boto3.client("lambda")


def handler(event, context):
    seen = {}
    for record in event.get("Records", []):
        trigger = record.get("eventTriggerName", "unnamed")
        custom = record.get("customData")
        seen[trigger + ":custom"] = "absent" if custom is None else custom or "empty"
        seen[trigger + ":repo"] = record.get("eventSourceARN", "").split(":")[-1]
        for ref in record.get("codecommit", {}).get("references", []):
            if ref.get("deleted"):
                kind = "deleted"
            elif ref.get("created"):
                kind = "created"
            else:
                kind = "updated"
            seen[trigger + ":" + kind + ":" + ref["ref"].split("/")[-1]] = ref.get("commit", "none")
    for attempt in range(6):
        try:
            _lambda.tag_resource(Resource=context.invoked_function_arn, Tags=seen)
            break
        except ClientError as exc:
            # Two deliveries tagging the function at once conflict; the later one retries.
            if exc.response["Error"]["Code"] != "ResourceConflictException" or attempt == 5:
                raise
            time.sleep(0.5 * 2 ** attempt)
    return sorted(seen)
'''


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_role(iam, role, policy):
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _recorder(ctx, iam, lam, stem):
    """A function whose role may tag only the function itself; returns its ARN once it can."""
    role = ctx.unique_name(f"{stem}-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role, "self-tag"), "NoSuchEntity"))
    name = ctx.unique_name(f"{stem}-fn-")
    partition = role_arn.split(":")[1]
    own = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{name}"
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "lambda:TagResource", "Resource": own}]}
    iam.put_role_policy(RoleName=role, PolicyName="self-tag", PolicyDocument=json.dumps(grant))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("recorder.py", _RECORDER)
    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="recorder.handler", Code={"ZipFile": buf.getvalue()}, Timeout=30,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until it propagates.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    assert fn_arn == own, f"the function's ARN has the shape {fn_arn.split(':')[:6]!r}"

    probe = {"Records": [{"eventTriggerName": "probe", "eventSourceARN": "none"}]}
    answer, body = None, b""
    for attempt in range(10):
        answer = lam.invoke(FunctionName=name, Payload=json.dumps(probe).encode())
        body = answer["Payload"].read()
        if "FunctionError" not in answer:
            break
        # The inline policy is not yet effective for the role's sessions.
        time.sleep(min(2 ** attempt, 10))
    assert "FunctionError" not in answer, (
        f"the function could not tag itself after the grant: {body[-400:]!r}"
    )
    return name, fn_arn


def _poll_tags(ctx, lam, fn_arn, until, what):
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(180.0, left - 60.0))
    seen = {}
    while True:
        seen = lam.list_tags(Resource=fn_arn)["Tags"]
        if until(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never reached the function; its tags were {seen!r}")
        time.sleep(2)


def _repository(ctx, cc, stem):
    name = ctx.unique_name(stem)
    arn = cc.create_repository(
        repositoryName=name, tags={"sim2real": CHECK})["repositoryMetadata"]["Arn"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=name))
    return name, arn


def _allow(ctx, lam, fn, sid, repo_arn):
    lam.add_permission(
        FunctionName=fn, StatementId=sid, Action="lambda:InvokeFunction",
        Principal="codecommit.amazonaws.com", SourceArn=repo_arn, SourceAccount=ctx.account,
    )
    ctx.on_cleanup(_teardown(lambda: lam.remove_permission(FunctionName=fn, StatementId=sid),
                             "ResourceNotFoundException"))


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Each repository's triggers are set by its own PutRepositoryTriggers request, and a function
    grant scoped to one repository's ARN does not let another repository's trigger invoke it.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-notify-lambda-cc.html
    """
    iam, lam, cc = ctx.client("iam"), ctx.client("lambda"), ctx.client("codecommit")
    fn, fn_arn = _recorder(ctx, iam, lam, "sim2real-xsvc-ccsc")
    granted, granted_arn = _repository(ctx, cc, "sim2real-xsvc-ccsc-granted-")
    other, other_arn = _repository(ctx, cc, "sim2real-xsvc-ccsc-other-")
    _allow(ctx, lam, fn, "granted-repository", granted_arn)

    on_granted = {"name": "to-recorder-g", "destinationArn": fn_arn, "events": ["all"],
                  "branches": []}
    on_other = {"name": "to-recorder-o", "destinationArn": fn_arn, "events": ["all"],
                "branches": []}
    cc.put_repository_triggers(repositoryName=granted, triggers=[on_granted])
    cc.put_repository_triggers(repositoryName=other, triggers=[on_other])
    names = {r: [t["name"] for t in cc.get_repository_triggers(repositoryName=r)["triggers"]]
             for r in (granted, other)}
    assert names == {granted: ["to-recorder-g"], other: ["to-recorder-o"]}, (
        f"each repository should hold only the trigger its own request set: {names!r}"
    )

    tested = cc.test_repository_triggers(repositoryName=granted, triggers=[on_granted])
    assert tested["successfulExecutions"] == ["to-recorder-g"] and not tested["failedExecutions"], (
        f"the granted repository's trigger test answered {tested!r}"
    )
    refused = cc.test_repository_triggers(repositoryName=other, triggers=[on_other])
    failures = [(f.get("trigger"), f.get("failureMessage")) for f in refused["failedExecutions"]]
    expected = ("AWS CodeCommit does not have access to the destination, the destination's KMS "
                "key or the destination does not exist.")
    assert refused["successfulExecutions"] == [] and failures == [("to-recorder-o", expected)], (
        f"the repository outside the grant should fail its test with {expected!r}: {refused!r}"
    )

    # The ungranted repository commits first, so its trigger fires before the granted one's.
    ungranted = cc.put_file(repositoryName=other, branchName="main", filePath="b.txt",
                            fileContent=b"other\n", commitMessage="seed")["commitId"]
    started = time.monotonic()
    first = cc.put_file(repositoryName=granted, branchName="main", filePath="a.txt",
                        fileContent=b"granted\n", commitMessage="seed")["commitId"]
    seen = _poll_tags(ctx, lam, fn_arn, lambda t: t.get("to-recorder-g:updated:main") == first,
                      "the granted repository's commit")
    latency = time.monotonic() - started
    assert seen.get("to-recorder-g:repo") == granted, (
        f"the delivered record named repository {seen.get('to-recorder-g:repo')!r}"
    )
    # Hold the absence past the granted delivery for at least as long as that delivery took.
    hold_until = time.monotonic() + max(15.0, min(60.0, 2 * latency))
    while time.monotonic() < hold_until:
        seen = lam.list_tags(Resource=fn_arn)["Tags"]
        stray = sorted(k for k in seen if k.startswith("to-recorder-o:"))
        assert stray == [], f"the ungranted repository's trigger reached the function: {stray!r}"
        time.sleep(2)
    statement = json.loads(lam.get_policy(FunctionName=fn)["Policy"])["Statement"]
    scopes = [s["Condition"]["ArnLike"]["AWS:SourceArn"] for s in statement]
    assert scopes == [granted_arn], (
        f"the function's grants are scoped to {len(scopes)} source(s), expected only the granted "
        "repository"
    )

    _allow(ctx, lam, fn, "other-repository", other_arn)
    retested = None
    for attempt in range(8):
        retested = cc.test_repository_triggers(repositoryName=other, triggers=[on_other])
        if not retested["failedExecutions"]:
            break
        time.sleep(min(2 ** attempt, 8))
    assert retested["successfulExecutions"] == ["to-recorder-o"], (
        f"once granted, the other repository's trigger test answered {retested!r}"
    )
    second = cc.put_file(repositoryName=other, branchName="main", filePath="c.txt",
                         fileContent=b"granted now\n", parentCommitId=ungranted,
                         commitMessage="after the grant")["commitId"]
    seen = _poll_tags(ctx, lam, fn_arn, lambda t: t.get("to-recorder-o:updated:main") == second,
                      "the newly granted repository's commit")
    assert seen.get("to-recorder-o:repo") == other, (
        f"the delivered record named repository {seen.get('to-recorder-o:repo')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
