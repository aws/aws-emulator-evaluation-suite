"""trigger-custom-data-reaches-the-function-and-leaves-with-the-configuration."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trigger-custom-data-reaches-the-function-and-leaves-with-the-configuration"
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """The customData of a PutRepositoryTriggers trigger is appended to the record CodeCommit sends
    the function on a real ref update; once the set is replaced by one without it, the next has none.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-notify-lambda-cc.html
    """
    iam, lam, cc = ctx.client("iam"), ctx.client("lambda"), ctx.client("codecommit")
    fn, fn_arn = _recorder(ctx, iam, lam, "sim2real-xsvc-cccd")

    repo = ctx.unique_name("sim2real-xsvc-cccd-repo-")
    repo_arn = cc.create_repository(
        repositoryName=repo, tags={"sim2real": CHECK})["repositoryMetadata"]["Arn"]
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=repo))
    lam.add_permission(
        FunctionName=fn, StatementId="from-repository", Action="lambda:InvokeFunction",
        Principal="codecommit.amazonaws.com", SourceArn=repo_arn, SourceAccount=ctx.account,
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=fn, StatementId="from-repository"),
        "ResourceNotFoundException"))

    custom = f"release-channel {repo[-8:]}"
    plain = {"name": "notify", "destinationArn": fn_arn, "events": ["all"], "branches": []}
    cc.put_repository_triggers(repositoryName=repo, triggers=[dict(plain, customData=custom)])
    stored = [(t["name"], t.get("customData")) for t in
              cc.get_repository_triggers(repositoryName=repo)["triggers"]]
    assert stored == [("notify", custom)], f"the stored trigger set is {stored!r}"

    first = cc.put_file(repositoryName=repo, branchName="main", filePath="notes.txt",
                        fileContent=b"first line\n", commitMessage="seed")["commitId"]
    seen = _poll_tags(ctx, lam, fn_arn, lambda t: t.get("notify:updated:main") == first,
                      "the first commit on main")
    assert seen.get("notify:custom") == custom, (
        f"the record for the first commit carried customData {seen.get('notify:custom')!r}, "
        f"expected {custom!r}"
    )
    assert seen.get("notify:repo") == repo, (
        f"the record named repository {seen.get('notify:repo')!r}, expected {repo!r}"
    )

    cc.put_repository_triggers(repositoryName=repo, triggers=[plain])
    stored = [(t["name"], t.get("customData", "")) for t in
              cc.get_repository_triggers(repositoryName=repo)["triggers"]]
    assert stored == [("notify", "")], f"the replaced trigger set is {stored!r}"

    second = cc.put_file(repositoryName=repo, branchName="main", filePath="notes.txt",
                         fileContent=b"first line\nsecond line\n", parentCommitId=first,
                         commitMessage="extend")["commitId"]
    seen = _poll_tags(ctx, lam, fn_arn, lambda t: t.get("notify:updated:main") == second,
                      "the second commit on main")
    assert seen.get("notify:custom") == "absent", (
        "after customData was removed from the trigger, the record still carried "
        f"{seen.get('notify:custom')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
