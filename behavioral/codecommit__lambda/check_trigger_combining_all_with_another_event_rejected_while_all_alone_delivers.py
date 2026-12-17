"""trigger-combining-all-with-another-event-rejected-while-all-alone-delivers."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trigger-combining-all-with-another-event-rejected-while-all-alone-delivers"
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


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """PutRepositoryTriggers refuses a Lambda trigger listing 'all' beside another event with
    InvalidRepositoryTriggerEventsException and keeps the stored set; 'all' alone delivers each kind.

    Reference: https://docs.aws.amazon.com/codecommit/latest/APIReference/API_RepositoryTrigger.html
    """
    iam, lam, cc = ctx.client("iam"), ctx.client("lambda"), ctx.client("codecommit")
    fn, fn_arn = _recorder(ctx, iam, lam, "sim2real-xsvc-ccal")
    repo = ctx.unique_name("sim2real-xsvc-ccal-repo-")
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

    kept = {"name": "pushes", "destinationArn": fn_arn, "events": ["updateReference"],
            "branches": []}
    kept_id = cc.put_repository_triggers(repositoryName=repo, triggers=[kept])["configurationId"]

    mixed = {"name": "everything", "destinationArn": fn_arn,
             "events": ["all", "deleteReference"], "branches": []}
    got = _refusal(lambda: cc.put_repository_triggers(repositoryName=repo, triggers=[mixed]))
    assert got == ("InvalidRepositoryTriggerEventsException",
                   "Repository trigger events cannot contain 'all' and additional event types "
                   "simultaneously"), f"a trigger mixing 'all' with deleteReference got {got!r}"
    after = cc.get_repository_triggers(repositoryName=repo)
    assert after["configurationId"] == kept_id and [
        (t["name"], t["events"]) for t in after["triggers"]
    ] == [("pushes", ["updateReference"])], (
        f"the refused request changed the stored trigger set: {after['triggers']!r}"
    )

    alone = dict(mixed, events=["all"])
    cc.put_repository_triggers(repositoryName=repo, triggers=[alone])
    stored = [(t["name"], t["events"]) for t in
              cc.get_repository_triggers(repositoryName=repo)["triggers"]]
    assert stored == [("everything", ["all"])], f"'all' alone was stored as {stored!r}"

    seed = cc.put_file(repositoryName=repo, branchName="main", filePath="seed.txt",
                       fileContent=b"seed\n", commitMessage="seed")["commitId"]
    _poll_tags(ctx, lam, fn_arn, lambda t: t.get("everything:updated:main") == seed,
               "the commit on main")
    cc.create_branch(repositoryName=repo, branchName="topic", commitId=seed)
    _poll_tags(ctx, lam, fn_arn, lambda t: t.get("everything:created:topic") == seed,
               "the creation of branch topic")
    cc.delete_branch(repositoryName=repo, branchName="topic")
    seen = _poll_tags(ctx, lam, fn_arn, lambda t: "everything:deleted:topic" in t,
                      "the deletion of branch topic")
    assert seen["everything:deleted:topic"] == seed, (
        f"the deletion of topic named commit {seen['everything:deleted:topic']!r}, not its tip"
    )
    assert seen.get("everything:repo") == repo, (
        f"the delivered record named repository {seen.get('everything:repo')!r}"
    )
    assert seen.get("pushes:repo") is None, (
        "the trigger replaced before the first commit still delivered a record"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
