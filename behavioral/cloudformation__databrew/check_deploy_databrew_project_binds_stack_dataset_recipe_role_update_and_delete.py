"""deploy-databrew-project-binds-stack-dataset-recipe-role-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-databrew-project-binds-stack-dataset-recipe-role-update-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "databrew"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline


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
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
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


# ---- Check-specific: the template, then run(). ----

_INPUT_KEY = "landing/meters.csv"
_INPUT_CSV = "meter,reading\nnorth-1,41\nsouth-2,17\neast-3,29\n"


def _resources(names, sample, layer, with_project):
    """Bucket, reader role, dataset and recipe, plus the project that ties them together."""
    resources = {
        "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {
            "BucketName": names["bucket"],
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True, "BlockPublicPolicy": True,
                "IgnorePublicAcls": True, "RestrictPublicBuckets": True,
            },
        }},
        "Role": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "databrew.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }]},
            "Policies": [{"PolicyName": "read-meter-input", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
                    "Resource": [{"Fn::GetAtt": ["Bucket", "Arn"]},
                                 {"Fn::Sub": "${Bucket.Arn}/*"}],
                }],
            }}],
        }},
        "Dataset": {"Type": "AWS::DataBrew::Dataset", "Properties": {
            "Name": names["dataset"], "Format": "CSV",
            "Input": {"S3InputDefinition": {"Bucket": {"Ref": "Bucket"}, "Key": _INPUT_KEY}},
        }},
        "Recipe": {"Type": "AWS::DataBrew::Recipe", "Properties": {
            "Name": names["recipe"],
            "Steps": [{"Action": {"Operation": "UPPER_CASE",
                                  "Parameters": {"SourceColumn": "meter"}}}],
        }},
    }
    if with_project:
        resources["Project"] = {"Type": "AWS::DataBrew::Project", "Properties": {
            "Name": names["project"],
            "DatasetName": {"Ref": "Dataset"},
            "RecipeName": {"Ref": "Recipe"},
            "RoleArn": {"Fn::GetAtt": ["Role", "Arn"]},
            "Sample": sample,
            "Tags": [{"Key": "sim2real-layer", "Value": layer}],
        }}
    return resources


def _template(names, sample=None, layer=None, with_project=True):
    outputs = {
        "BucketRef": {"Value": {"Ref": "Bucket"}},
        "DatasetRef": {"Value": {"Ref": "Dataset"}},
        "RecipeRef": {"Value": {"Ref": "Recipe"}},
        "RoleArn": {"Value": {"Fn::GetAtt": ["Role", "Arn"]}},
    }
    if with_project:
        outputs["ProjectRef"] = {"Value": {"Ref": "Project"}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": _resources(names, sample, layer, with_project),
        "Outputs": outputs,
    })


def _empty_bucket(s3, bucket):
    """Delete every object so the stack can delete its bucket; a bucket already gone is done."""
    try:
        keys = [o["Key"] for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for key in keys:
        s3.delete_object(Bucket=bucket, Key=key)


def _failures(cf, stack_id):
    """(logical id, reason) of every *_FAILED event of the stack, oldest first."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e["ResourceStatus"].endswith("_FAILED")]


def _own_tags(tag_map):
    """The project's tags without the aws:-reserved system keys."""
    return {k: v for k, v in (tag_map or {}).items() if not k.startswith("aws:")}


def _listed_project_names(brew, name):
    return [p["Name"] for p in paginate(brew, "list_projects", "Projects") if p["Name"] == name]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation DataBrew project binds the stack's dataset, recipe and role, as DataBrew reads.

    An in-place update changes its sample and tag on the same project; the stack delete removes it.
    """
    cf = ctx.client("cloudformation")
    brew = ctx.client("databrew")
    stack = ctx.unique_name("sim2real-cfnbrew-proj-")
    names = {
        "bucket": ctx.unique_name("sim2real-cfnbrew-proj-in-"),
        "dataset": ctx.unique_name("sim2real-cfnbrew-proj-ds-"),
        "recipe": ctx.unique_name("sim2real-cfnbrew-proj-rcp-"),
        "project": ctx.unique_name("sim2real-cfnbrew-proj-p-"),
    }
    first_sample = {"Type": "LAST_N", "Size": 250}

    # DataBrew reads the dataset's object when it creates a project, so the input lands first.
    stack_id = create_stack(ctx, cf, stack, _template(names, with_project=False),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {_failures(cf, stack_id)!r}"
    )
    bucket = stack_outputs(cf, stack_id)["BucketRef"]
    s3 = ctx.client("s3")
    s3.put_object(Bucket=bucket, Key=_INPUT_KEY, Body=_INPUT_CSV.encode())
    ctx.on_cleanup(lambda b=bucket: _empty_bucket(s3, b))

    cf.update_stack(StackName=stack_id, TemplateBody=_template(names, first_sample, "first"),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"project-adding update ended {status!r}: {_failures(cf, stack_id)!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    project = names["project"]

    # Ref against the paginated ListProjects, an independent read from DescribeProject.
    listed = until(lambda: _listed_project_names(brew, project), bool)
    assert listed == [out["ProjectRef"]] == [project], (
        f"ListProjects found {listed!r} for Ref {out['ProjectRef']!r}, declared {project!r}"
    )

    described = brew.describe_project(Name=project)
    want_arn = f"arn:{partition}:databrew:{ctx.region}:{ctx.account}:project/{project}"
    got = {k: described.get(k) for k in ("Name", "ResourceArn", "DatasetName", "RecipeName",
                                         "RoleArn", "Sample")}
    want = {"Name": project, "ResourceArn": want_arn, "DatasetName": out["DatasetRef"],
            "RecipeName": out["RecipeRef"], "RoleArn": out["RoleArn"], "Sample": first_sample}
    assert got == want, f"DescribeProject read {got!r}, expected {want!r}"
    assert (out["DatasetRef"], out["RecipeRef"]) == (names["dataset"], names["recipe"]), (
        f"dataset and recipe Refs {out['DatasetRef']!r}, {out['RecipeRef']!r}"
    )
    own = _own_tags(described.get("Tags"))
    assert own == {"sim2real": stack, "sim2real-layer": "first"}, f"project tags {own!r}"
    system = {k: v for k, v in described["Tags"].items() if k.startswith("aws:cloudformation:")}
    assert system == {"aws:cloudformation:stack-name": stack,
                      "aws:cloudformation:stack-id": stack_id,
                      "aws:cloudformation:logical-id": "Project"}, f"system tags {system!r}"

    # Sample and Tags update without interruption: the same project, read through DataBrew.
    second_sample = {"Type": "RANDOM", "Size": 120}
    cf.update_stack(StackName=stack_id, TemplateBody=_template(names, second_sample, "second"),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"sample-changing update ended {status!r}: {_failures(cf, stack_id)!r}"
    )
    after = until(lambda: brew.describe_project(Name=project),
                  lambda d: d.get("Sample") == second_sample
                  and _own_tags(d.get("Tags")).get("sim2real-layer") == "second")
    kept = (after["CreateDate"], after["ResourceArn"], after["RecipeName"], after["DatasetName"])
    assert kept == (described["CreateDate"], want_arn, names["recipe"], names["dataset"]), (
        f"updated project reads {kept!r}; it should be the same project with the same bindings"
    )
    assert _own_tags(after.get("Tags")) == {"sim2real": stack, "sim2real-layer": "second"}, (
        f"updated project tags {_own_tags(after.get('Tags'))!r}"
    )

    _empty_bucket(s3, bucket)
    delete_stack(cf, stack_id)
    gone = ("ResourceNotFoundException", f"The project {project} wasn't found.")
    until_raises(lambda: brew.describe_project(Name=project))
    expect_error(lambda: brew.describe_project(Name=project), *gone)
    still = until(lambda: _listed_project_names(brew, project), lambda r: r == [])
    assert still == [], f"the deleted project is still listed: {still!r}"
    expect_error(lambda: brew.update_project(Name=project, RoleArn=out["RoleArn"]),
                 "ResourceNotFoundException", f"The project {project} wasn't found.")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
