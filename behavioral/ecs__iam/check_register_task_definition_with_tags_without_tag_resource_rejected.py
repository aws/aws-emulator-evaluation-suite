"""register-task-definition-with-tags-without-tag-resource-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-task-definition-with-tags-without-tag-resource-rejected"
GROUP = "authorization"
SERVICES = ["ecs", "iam"]

_POLICY = "taskdef-grant"
_LABELS = [{"key": "workload", "value": "ledger-batch"}, {"key": "sim2real", "value": CHECK}]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _grant(with_tagging: bool) -> str:
    """Register and read task definitions; tagging on registration only when asked."""
    statements = [{"Effect": "Allow",
                   "Action": ["ecs:RegisterTaskDefinition", "ecs:DescribeTaskDefinition"],
                   "Resource": "*"}]
    if with_tagging:
        statements.append({"Effect": "Allow", "Action": "ecs:TagResource", "Resource": "*",
                           "Condition": {"StringEquals": {
                               "ecs:CreateAction": "RegisterTaskDefinition"}}})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the registration was expected to be refused, it returned {out!r}")


def _until_allowed(fn, what: str):
    """Call ``fn`` until a grant IAM just stored stops answering AccessDeniedException."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.8, 15.0)
    raise AssertionError(f"{what} was still denied")


def _retire(ecs, arn: str) -> None:
    """Deregister one revision if it is still active, then delete it."""
    found = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]
    if found["status"] == "ACTIVE":
        ecs.deregister_task_definition(taskDefinition=arn)
    if found["status"] != "DELETE_IN_PROGRESS":
        gone = ecs.delete_task_definitions(taskDefinitions=[arn])
        if gone.get("failures"):
            raise AssertionError(f"deleting {arn} reported {gone['failures']!r}")


def _retire_family(ecs, family: str) -> None:
    """Retire every active revision of ``family``, covering a registration that should not exist."""
    pages = ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family, status="ACTIVE")
    for arn in [a for p in pages for a in p["taskDefinitionArns"]]:
        if arn.rsplit("/", 1)[-1].rsplit(":", 1)[0] == family:
            _retire(ecs, arn)


def _active_revisions(ecs, family: str) -> list:
    pages = ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family, status="ACTIVE")
    return sorted(a for p in pages for a in p["taskDefinitionArns"]
                  if a.rsplit("/", 1)[-1].rsplit(":", 1)[0] == family)


def _pairs(tag_list: list) -> list:
    return sorted((t["key"], t["value"]) for t in tag_list)


def _described(ecs, arn: str) -> tuple:
    """``(revision, status, registeredBy, tags)`` as DescribeTaskDefinition reports them."""
    got = ecs.describe_task_definition(taskDefinition=arn, include=["TAGS"])
    td = got["taskDefinition"]
    return td["revision"], td["status"], td.get("registeredBy"), got.get("tags", [])


def _settled(read, want, deadline_s: float):
    """Poll ``read()`` until it equals ``want`` or the deadline passes; return the last answer."""
    deadline = time.monotonic() + deadline_s
    while True:
        got = read()
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2.0)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A principal allowed RegisterTaskDefinition but not ecs:TagResource registers untagged, is
    refused with AccessDeniedException once the request carries tags, and the refusal makes no
    revision; granting TagResource for RegisterTaskDefinition admits the identical request.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/supported-iam-actions-tagging.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RegisterTaskDefinition.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    family = ctx.unique_name("sim2real-xsvc-tdtag-")
    role = ctx.unique_name("sim2real-xsvc-tdtagger-")
    session = ctx.unique_name("tdtag-")

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=_grant(False))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _retire_family(ecs, family))

    creds = _until_assumed(sts, role_arn, session)
    scoped = {"aws_access_key_id": creds["AccessKeyId"],
              "aws_secret_access_key": creds["SecretAccessKey"],
              "aws_session_token": creds["SessionToken"]}
    gated = ctx.client("ecs", creds=scoped)
    caller = ctx.client("sts", creds=scoped).get_caller_identity()["Arn"]
    assert re.fullmatch(rf"arn:{partition}:sts::{ctx.account}:assumed-role/{re.escape(role)}/"
                        rf"{re.escape(session)}", caller), f"assumed identity reads {caller!r}"

    request = {
        "family": family,
        "requiresCompatibilities": ["FARGATE"],
        "networkMode": "awsvpc",
        "cpu": "256",
        "memory": "512",
        "containerDefinitions": [{"name": "app", "essential": True,
                                  "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
                                  "command": ["true"]}],
    }

    plain = _until_allowed(lambda: gated.register_task_definition(**request),
                           "RegisterTaskDefinition without tags")
    first = plain["taskDefinition"]
    first_arn = first["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=first_arn: _retire(ecs, a))
    assert re.fullmatch(rf"arn:{partition}:ecs:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"task-definition/{re.escape(family)}:1", first_arn), (
        f"the untagged registration returned ARN {first_arn!r}")
    assert (first["revision"], first["status"]) == (1, "ACTIVE"), (
        f"the untagged registration returned revision {first['revision']!r}, "
        f"status {first['status']!r}")
    assert first.get("registeredBy") == caller, (
        f"the untagged registration names registeredBy {first.get('registeredBy')!r}")
    assert plain.get("tags", []) == [], f"the untagged registration echoed tags {plain.get('tags')!r}"

    read = _settled(lambda: _described(ecs, first_arn), (1, "ACTIVE", caller, []), 60.0)
    assert read == (1, "ACTIVE", caller, []), (
        f"DescribeTaskDefinition of revision 1 reads (revision, status, registeredBy, tags) {read!r}")

    code, message = _refusal(lambda: gated.register_task_definition(**request, tags=_LABELS))
    assert code == "AccessDeniedException", f"the tagged registration answered code {code!r}"
    expected = (f"User: {caller} is not authorized to perform: ecs:TagResource on resource: "
                f"arn:{partition}:ecs:{ctx.region}:{ctx.account}:task-definition/{family}:* "
                f"because no identity-based policy allows the ecs:TagResource action")
    assert message == expected, f"the tagged registration answered message {message!r}"
    listed = _settled(lambda: _active_revisions(ecs, family), [first_arn], 60.0)
    assert listed == [first_arn], f"after the refusal the family's active revisions are {listed!r}"

    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=_grant(True))
    tagged = _until_allowed(lambda: gated.register_task_definition(**request, tags=_LABELS),
                            "RegisterTaskDefinition with tags once TagResource is granted")
    second = tagged["taskDefinition"]
    second_arn = second["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=second_arn: _retire(ecs, a))
    assert second_arn == f"{first_arn[:-2]}:2", (
        f"the admitted tagged registration returned ARN {second_arn!r}")
    assert (second["status"], second.get("registeredBy")) == ("ACTIVE", caller), (
        f"the admitted registration reads status {second['status']!r}, "
        f"registeredBy {second.get('registeredBy')!r}")
    want = _pairs(_LABELS)
    assert _pairs(tagged.get("tags", [])) == want, (
        f"the admitted registration echoed tags {tagged.get('tags')!r}")

    stored = _settled(lambda: _pairs(ecs.list_tags_for_resource(resourceArn=second_arn)["tags"]),
                      want, 60.0)
    assert stored == want, f"revision 2 stores tags {stored!r}"
    untouched = ecs.list_tags_for_resource(resourceArn=first_arn)["tags"]
    assert untouched == [], f"revision 1 gained tags {untouched!r}"
    listed = _settled(lambda: _active_revisions(ecs, family), [first_arn, second_arn], 60.0)
    assert listed == [first_arn, second_arn], f"the family's active revisions are {listed!r}"


def _until_assumed(sts, role_arn: str, session: str) -> dict:
    """AssumeRole on a role IAM just created, retrying while it is not yet assumable."""
    pause = 2.0
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.8, 15.0)
    raise AssertionError("the role never became assumable")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
