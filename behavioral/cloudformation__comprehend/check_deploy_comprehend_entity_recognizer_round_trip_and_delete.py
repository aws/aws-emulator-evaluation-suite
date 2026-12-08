"""deploy-comprehend-entity-recognizer-round-trip-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-comprehend-entity-recognizer-round-trip-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "comprehend"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by name; a stack that never existed is nothing to delete."""
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the training data, the template, then run(). ----

_GONE = ("ResourceNotFoundException", "RESOURCE_NOT_FOUND: Could not find specified resource.")
_TRAIN_BUDGET_S = 3000.0  # the create handler returns only once the model has trained
_ENTITY_TYPE = "PART_CODE"
_PARTS = [f"ZK-{4100 + 7 * i}" for i in range(30)]
_PHRASES = [
    "The warehouse shipped part {} to the north assembly line this morning.",
    "A technician replaced part {} after the inspection found surface wear.",
    "Order forty units of part {} before the quarterly maintenance window opens.",
    "Part {} passed the vibration test and was cleared for installation.",
]


def _training_files():
    """One document per line, each naming one part code, and the entity list of those codes."""
    lines = [phrase.format(part) for phrase in _PHRASES for part in _PARTS]
    entity_rows = ["Text,Type"] + [f"{part},{_ENTITY_TYPE}" for part in _PARTS]
    return "\n".join(lines) + "\n", "\n".join(entity_rows) + "\n"


def _empty_and_delete_bucket(s3, bucket):
    keys = [{"Key": o["Key"]} for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)]
    if keys:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _template(recognizer, bucket, stage):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "comprehend.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
    }]}
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject",
         "Resource": {"Fn::Sub": f"arn:${{AWS::Partition}}:s3:::{bucket}/train/*"}},
        {"Effect": "Allow", "Action": "s3:ListBucket",
         "Resource": {"Fn::Sub": f"arn:${{AWS::Partition}}:s3:::{bucket}"}},
    ]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"TrainingRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": trust,
            "Policies": [{"PolicyName": "read-training-data", "PolicyDocument": access}],
        }}, "Recognizer": {"Type": "AWS::Comprehend::EntityRecognizer", "Properties": {
            "RecognizerName": recognizer,
            "VersionName": "v1",
            "LanguageCode": "en",
            "DataAccessRoleArn": {"Fn::GetAtt": ["TrainingRole", "Arn"]},
            "InputDataConfig": {
                "DataFormat": "COMPREHEND_CSV",
                "EntityTypes": [{"Type": _ENTITY_TYPE}],
                "Documents": {"S3Uri": f"s3://{bucket}/train/docs.txt",
                              "InputFormat": "ONE_DOC_PER_LINE"},
                "EntityList": {"S3Uri": f"s3://{bucket}/train/entities.csv"},
            },
            "Tags": [{"Key": "sim2real-stage", "Value": stage}],
        }}},
        "Outputs": {
            "RecognizerRef": {"Value": {"Ref": "Recognizer"}},
            "RecognizerArn": {"Value": {"Fn::GetAtt": ["Recognizer", "Arn"]}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["TrainingRole", "Arn"]}},
        },
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack-declared Comprehend entity recognizer trains and reads back through Comprehend.

    Ref, GetAtt, role, data config and tags match Comprehend's control-plane reads (the model is not
    invoked); a tag-only update keeps the same model; deleting the stack deletes the recognizer.
    """
    cf = ctx.client("cloudformation")
    comprehend = ctx.client("comprehend")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    stack = ctx.unique_name("sim2real-cfncer-")
    bucket = ctx.unique_name("sim2real-cfncer-data-")
    recognizer = ctx.unique_name("sim2real-cfncer-rec-")

    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    docs, entities = _training_files()
    s3.put_object(Bucket=bucket, Key="train/docs.txt", Body=docs.encode("utf-8"))
    s3.put_object(Bucket=bucket, Key="train/entities.csv", Body=entities.encode("utf-8"))

    stack_id = create_stack(ctx, cf, stack, _template(recognizer, bucket, "first"),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_TRAIN_BUDGET_S)
    if status != "CREATE_COMPLETE":
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in stack_events(cf, stack_id) if e["ResourceStatus"] == "CREATE_FAILED"]
        raise AssertionError(f"stack ended {status!r}: {failed!r}")
    out = stack_outputs(cf, stack_id)
    role_arn = out["RoleArn"]
    partition = stack_id.split(":")[1]
    role_name = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="TrainingRole"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert re.fullmatch(r"[\w+=,.@-]{1,64}", role_name), (
        f"role PhysicalResourceId is not an IAM role name ({len(role_name)} chars)"
    )
    want_role = f"arn:{partition}:iam::{ctx.account}:role/{role_name}"
    assert role_arn == want_role, (
        "GetAtt role Arn is not arn:<partition>:iam::<account>:role/<the role's physical id>"
    )
    assert iam.get_role(RoleName=role_name)["Role"]["Arn"] == want_role, (
        "IAM reads a different Arn for the stack's role than its GetAtt"
    )
    want_arn = (f"arn:{partition}:comprehend:{ctx.region}:{ctx.account}:"
                f"entity-recognizer/{recognizer}/version/v1")
    assert (out["RecognizerRef"], out["RecognizerArn"]) == (want_arn, want_arn), (
        f"Ref {out['RecognizerRef']!r} and GetAtt Arn {out['RecognizerArn']!r}, "
        f"expected both {want_arn!r}"
    )
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Recognizer"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == want_arn, f"PhysicalResourceId {physical!r}, expected {want_arn!r}"

    # Ref against an independent, paginated list filtered by the declared name.
    listed = until(
        lambda: [p["EntityRecognizerArn"] for p in paginate(
            comprehend, "list_entity_recognizers", "EntityRecognizerPropertiesList",
            Filter={"RecognizerName": recognizer})],
        bool,
    )
    assert listed == [want_arn], f"ListEntityRecognizers by name found {listed!r}"

    props = comprehend.describe_entity_recognizer(
        EntityRecognizerArn=want_arn)["EntityRecognizerProperties"]
    got = {k: props.get(k) for k in ("EntityRecognizerArn", "Status", "LanguageCode",
                                     "DataAccessRoleArn", "VersionName")}
    assert got == {"EntityRecognizerArn": want_arn, "Status": "TRAINED", "LanguageCode": "en",
                   "DataAccessRoleArn": role_arn, "VersionName": "v1"}, f"recognizer {got!r}"
    config = props["InputDataConfig"]
    got_config = (config.get("DataFormat"), config.get("EntityTypes"),
                  config.get("Documents", {}).get("S3Uri"),
                  config.get("Documents", {}).get("InputFormat"),
                  config.get("EntityList", {}).get("S3Uri"))
    assert got_config == ("COMPREHEND_CSV", [{"Type": _ENTITY_TYPE}],
                          f"s3://{bucket}/train/docs.txt", "ONE_DOC_PER_LINE",
                          f"s3://{bucket}/train/entities.csv"), f"InputDataConfig {config!r}"

    def user_tags():
        rows = comprehend.list_tags_for_resource(ResourceArn=want_arn)["Tags"]
        return {t["Key"]: t["Value"] for t in rows if not t["Key"].startswith("aws:")}

    first_tags = user_tags()
    assert first_tags == {"sim2real": stack, "sim2real-stage": "first"}, (
        f"recognizer tags {first_tags!r}"
    )

    # Tags are the one updatable property: the update must keep the trained model in place.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(recognizer, bucket, "second"),
                    Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": stack}])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"tag update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after_tags = until(user_tags, lambda t: t.get("sim2real-stage") == "second")
    assert after_tags == {"sim2real": stack, "sim2real-stage": "second"}, (
        f"tags after update {after_tags!r}"
    )
    again = comprehend.describe_entity_recognizer(
        EntityRecognizerArn=want_arn)["EntityRecognizerProperties"]
    assert (again["Status"], again["SubmitTime"]) == ("TRAINED", props["SubmitTime"]), (
        f"after the tag update the recognizer reads {again['Status']!r} submitted "
        f"{again['SubmitTime']!r}, expected the same TRAINED model"
    )
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Recognizer"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == want_arn, f"update replaced the recognizer: {physical!r}"

    delete_stack(cf, stack_id)
    until_raises(
        lambda: comprehend.describe_entity_recognizer(EntityRecognizerArn=want_arn),
        timeout_s=300.0,
    )
    expect_error(lambda: comprehend.describe_entity_recognizer(EntityRecognizerArn=want_arn),
                 *_GONE)
    gone = until(
        lambda: [p["EntityRecognizerArn"] for p in paginate(
            comprehend, "list_entity_recognizers", "EntityRecognizerPropertiesList",
            Filter={"RecognizerName": recognizer})],
        lambda arns: arns == [],
    )
    assert gone == [], f"the deleted recognizer is still listed: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
