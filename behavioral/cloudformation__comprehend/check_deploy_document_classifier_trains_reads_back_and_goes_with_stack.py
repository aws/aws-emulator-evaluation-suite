"""deploy-document-classifier-trains-reads-back-and-goes-with-stack."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-document-classifier-trains-reads-back-and-goes-with-stack"
GROUP = "deploy"
SERVICES = ["cloudformation", "comprehend"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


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


# ---- Check-specific: the training corpus, the template, then run(). ----

# CreateDocumentClassifier trains before CloudFormation reports the resource complete.
_TRAINING_WAIT_S = 3000.0
_GONE = ("ResourceNotFoundException", "RESOURCE_NOT_FOUND: Could not find specified resource.")
_PER_LABEL = 60  # the guide's CSV minimum for multi-class mode is 50 documents per label


def _corpus() -> list[tuple[str, str]]:
    """Two labels of distinct one-line documents; the label sits in the CSV's first column."""
    teams = ["harbor", "summit", "valley", "river", "canyon", "prairie"]
    games = ["soccer", "hockey", "basketball", "rugby", "volleyball", "baseball",
             "cricket", "handball", "lacrosse", "softball"]
    places = ["the coast", "the mountains", "the northern plains", "the river delta",
              "the desert basin", "the eastern islands"]
    skies = ["heavy rain", "dense fog", "light snow", "strong wind", "clear sunshine",
             "scattered thunderstorms", "freezing drizzle", "high humidity", "dry heat",
             "low clouds"]
    rows = []
    for i, team in enumerate(teams):
        for j, game in enumerate(games):
            rows.append(("SPORTS", f"The {team} {game} squad scored {i * 10 + j + 3} points "
                                   "and celebrated the win with the coach after the final whistle"))
    for i, place in enumerate(places):
        for j, sky in enumerate(skies):
            rows.append(("WEATHER", f"Forecasters expect {sky} over {place} tomorrow with "
                                    f"temperatures near {i * 10 + j + 2} degrees and a falling barometer"))
    return rows


def _base_resources(tag) -> dict:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehend.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
        }],
    }
    read_training = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": {"Fn::Sub": "arn:${AWS::Partition}:s3:::${TrainingBucket}/*"}},
            {"Effect": "Allow", "Action": "s3:ListBucket",
             "Resource": {"Fn::Sub": "arn:${AWS::Partition}:s3:::${TrainingBucket}"}},
        ],
    }
    return {
        "TrainingBucket": {"Type": "AWS::S3::Bucket", "Properties": {"Tags": tag}},
        "TrainingRole": {
            "Type": "AWS::IAM::Role",
            "Properties": {
                "AssumeRolePolicyDocument": trust,
                "Policies": [{"PolicyName": "read-training-data", "PolicyDocument": read_training}],
                "Tags": tag,
            },
        },
    }


def _template(classifier_name: str, training_key: str, with_classifier: bool) -> str:
    tag = [{"Key": "sim2real-classifier", "Value": classifier_name}]
    resources = _base_resources(tag)
    outputs = {
        "BucketName": {"Value": {"Ref": "TrainingBucket"}},
        "RoleArn": {"Value": {"Fn::GetAtt": ["TrainingRole", "Arn"]}},
    }
    if with_classifier:
        resources["Classifier"] = {
            "Type": "AWS::Comprehend::DocumentClassifier",
            "Properties": {
                "DocumentClassifierName": classifier_name,
                "DataAccessRoleArn": {"Fn::GetAtt": ["TrainingRole", "Arn"]},
                "LanguageCode": "en",
                "Mode": "MULTI_CLASS",
                "InputDataConfig": {
                    "DataFormat": "COMPREHEND_CSV",
                    "S3Uri": {"Fn::Sub": f"s3://${{TrainingBucket}}/{training_key}"},
                },
                "Tags": tag,
            },
        }
        outputs["ClassifierRef"] = {"Value": {"Ref": "Classifier"}}
        outputs["ClassifierArnAttr"] = {"Value": {"Fn::GetAtt": ["Classifier", "Arn"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _wait_training(cf, stack_id, timeout_s):
    """DescribeStacks until a terminal status, backing off from 2 s to 60 s between reads."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {timeout_s:.0f}s of training")
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _classifier_arns_named(comprehend, name) -> list[str]:
    """Every ListDocumentClassifiers ARN filtered to ``name``, across all pages."""
    arns, kwargs = [], {"Filter": {"DocumentClassifierName": name}}
    while True:
        page = comprehend.list_document_classifiers(**kwargs)
        arns.extend(p["DocumentClassifierArn"] for p in page.get("DocumentClassifierPropertiesList", []))
        if not page.get("NextToken"):
            return arns
        kwargs["NextToken"] = page["NextToken"]


def _empty_bucket(cf, s3, stack_id):
    """Delete every object in the stack's training bucket so the bucket can go with the stack."""
    if cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    for res in paginate(cf, "list_stack_resources", "StackResourceSummaries", StackName=stack_id):
        if res["LogicalResourceId"] != "TrainingBucket" or not res.get("PhysicalResourceId"):
            continue
        if res["ResourceStatus"] == "DELETE_COMPLETE":
            continue
        keys = [{"Key": o["Key"]} for o in paginate(
            s3, "list_objects_v2", "Contents", Bucket=res["PhysicalResourceId"])]
        if keys:
            s3.delete_objects(Bucket=res["PhysicalResourceId"], Delete={"Objects": keys})


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stacked AWS::Comprehend::DocumentClassifier completes only once trained: Comprehend reads
    it TRAINED with the template's role, input, mode, language, labels and tags, Ref and GetAtt
    give its ARN, and deleting the stack makes DescribeDocumentClassifier answer not found.
    """
    cf = ctx.client("cloudformation")
    comprehend = ctx.client("comprehend")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-cfn-dclf-")
    name = re.sub(r"[^A-Za-z0-9-]", "-", ctx.unique_name("sim2real-dclf-"))[:63].strip("-")
    key = "training/labelled.csv"

    stack_id = create_stack(ctx, cf, stack, _template(name, key, False), Capabilities=["CAPABILITY_IAM"])
    ctx.on_cleanup(lambda: _empty_bucket(cf, s3, stack_id))  # LIFO: before the stack delete
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"base stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    base = stack_outputs(cf, stack_id)
    rows = _corpus()
    body = "".join(f"{label},{text}\n" for label, text in rows)
    s3.put_object(Bucket=base["BucketName"], Key=key, Body=body.encode("utf-8"))

    cf.update_stack(StackName=stack_id, TemplateBody=_template(name, key, True),
                    Capabilities=["CAPABILITY_IAM"])
    status = _wait_training(cf, stack_id, _TRAINING_WAIT_S)
    assert status == "UPDATE_COMPLETE", (
        f"classifier update ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id), 'Classifier')!r}"
    )

    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    want_arn = f"arn:{partition}:comprehend:{ctx.region}:{ctx.account}:document-classifier/{name}"
    assert (out["ClassifierRef"], out["ClassifierArnAttr"]) == (want_arn, want_arn), (
        f"expected Ref and GetAtt Arn {want_arn!r}, got {out['ClassifierRef']!r} and "
        f"{out['ClassifierArnAttr']!r}"
    )
    listed = until(lambda: _classifier_arns_named(comprehend, name), bool)
    assert listed == [want_arn], f"ListDocumentClassifiers by name lists {listed!r}"

    props = comprehend.describe_document_classifier(
        DocumentClassifierArn=want_arn)["DocumentClassifierProperties"]
    assert props["Status"] == "TRAINED", (
        f"CloudFormation completed the classifier while Comprehend reports {props['Status']!r}: "
        f"{props.get('Message')!r}"
    )
    seen = {k: props.get(k) for k in ("DocumentClassifierArn", "LanguageCode", "Mode",
                                       "DataAccessRoleArn")}
    want = {"DocumentClassifierArn": want_arn, "LanguageCode": "en", "Mode": "MULTI_CLASS",
            "DataAccessRoleArn": base["RoleArn"]}
    assert seen == want, f"DescribeDocumentClassifier reads {seen!r}, the template declared {want!r}"
    data = props["InputDataConfig"]
    uri = f"s3://{base['BucketName']}/{key}"
    assert (data.get("DataFormat"), data.get("S3Uri")) == ("COMPREHEND_CSV", uri), (
        f"InputDataConfig reads {data!r}, expected COMPREHEND_CSV at {uri!r}"
    )
    meta = props["ClassifierMetadata"]
    counted = (meta["NumberOfLabels"], meta["NumberOfTrainedDocuments"] + meta["NumberOfTestDocuments"])
    assert counted == (2, len(rows)), (
        f"expected 2 labels over {len(rows)} documents, the metadata counts {counted!r} ({meta!r})"
    )
    clf_tags = {t["Key"]: t.get("Value") for t in
                comprehend.list_tags_for_resource(ResourceArn=want_arn)["Tags"]}
    ours = {k: clf_tags.get(k) for k in ("sim2real", "sim2real-classifier")}
    assert ours == {"sim2real": stack, "sim2real-classifier": name}, (
        f"the classifier carries tags {clf_tags!r}"
    )

    _empty_bucket(cf, s3, stack_id)
    delete_stack(cf, stack_id)
    until_raises(lambda: comprehend.describe_document_classifier(DocumentClassifierArn=want_arn))
    expect_error(lambda: comprehend.describe_document_classifier(DocumentClassifierArn=want_arn),
                 *_GONE)
    after = until(lambda: _classifier_arns_named(comprehend, name), lambda arns: arns == [])
    assert after == [], f"after the stack delete ListDocumentClassifiers still lists {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
