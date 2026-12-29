"""recommendation-template-formats-render-json-and-yaml-into-own-bucket."""
from __future__ import annotations

import json
import re
import time

import yaml
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recommendation-template-formats-render-json-and-yaml-into-own-bucket"
GROUP = "recommendation-templates"
SERVICES = ["resiliencehub", "dynamodb", "s3"]

_LOCKED = "AppVersionModel is currently being modified"
_DATABASE = "AWS::ResilienceHub::DatabaseAppComponent"
_ALARM = "AWS::CloudWatch::Alarm"


def _wait_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A poll deadline: ``cap_s``, cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, max(left - reserve_s, left / 2)))


def _assert_arn(ctx, arn: str, kind: str) -> None:
    """``arn`` is a Resilience Hub ARN of resource type ``kind`` in the caller's Region and account."""
    pattern = rf"arn:[^:]+:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:{kind}/[0-9a-f-]{{36}}"
    assert re.fullmatch(pattern, arn), f"expected a {kind} ARN of this account, got {arn!r}"


def _free_draft(call, attempts: int = 10):
    """Run ``call``, retrying only while the draft is locked by its own previous edit."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ConflictException" or _LOCKED not in err.get("Message", ""):
                raise
            if attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError("unreachable")


def _empty_and_delete_bucket(s3, name: str) -> None:
    """Delete every object the service wrote, then the bucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=name, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _delete_table(ddb, name: str) -> None:
    """Delete the table and wait until DynamoDB reports it gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _delete_app(rh, app_arn: str, budget_s: float) -> None:
    """Force-delete the app and read it until it is not found."""
    try:
        rh.delete_app(appArn=app_arn, forceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            rh.describe_app(appArn=app_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the app still reads {budget_s:.0f}s after DeleteApp")
        time.sleep(2)


def _delete_policy(rh, policy_arn: str, attempts: int = 5) -> None:
    """Delete the policy, backing off while a just-deleted app still references it."""
    for attempt in range(attempts):
        try:
            rh.delete_resiliency_policy(policyArn=policy_arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == attempts - 1:
                raise
            time.sleep(2.0 * 2 ** attempt)


def _template_row(rh, assessment_arn: str, template_arn: str) -> list[dict]:
    """This template's row in the assessment's template listing, read across all pages."""
    rows, token = [], None
    while True:
        kw = {"assessmentArn": assessment_arn}
        if token:
            kw["nextToken"] = token
        page = rh.list_recommendation_templates(**kw)
        rows.extend(
            t for t in page.get("recommendationTemplates", [])
            if t["recommendationTemplateArn"] == template_arn
        )
        token = page.get("nextToken")
        if not token:
            return rows


def _delete_listed_template(rh, assessment_arn: str, template_arn: str) -> None:
    """Delete the template while the assessment still lists it.

    A deleted template's ARN is refused as AccessDeniedException rather than not found, so the
    listing, not the delete's answer, decides whether it is already gone.
    """
    if _template_row(rh, assessment_arn, template_arn):
        rh.delete_recommendation_template(recommendationTemplateArn=template_arn)


def _settled_template(rh, assessment_arn: str, template_arn: str, budget_s: float) -> dict:
    """Read the template until its status is terminal."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = _template_row(rh, assessment_arn, template_arn)
        if rows and rows[0]["status"] in ("Success", "Failed"):
            return rows[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"template not terminal after {budget_s:.0f}s: {rows!r}")
        time.sleep(2)


def _template_bodies(s3, location: dict) -> dict[str, str]:
    """Key -> text of each alarm template under the reported location.

    Beside the template folder per recommendation type the location holds a README and a manifest.
    """
    bodies = {}
    for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=location["bucket"], Prefix=location["prefix"]
    ):
        for obj in page.get("Contents", []):
            if "alarm" not in obj["Key"].split("/")[:-1]:
                continue
            got = s3.get_object(Bucket=location["bucket"], Key=obj["Key"])
            bodies[obj["Key"]] = got["Body"].read().decode("utf-8")
    return bodies


class _CfnLoader(yaml.SafeLoader):
    """A YAML loader that reads CloudFormation short-form intrinsics as plain values."""


def _any_tag(loader, _suffix, node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_scalar(node)


_CfnLoader.add_multi_constructor("!", _any_tag)


def _alarm_ids(doc: dict) -> set[str]:
    """Logical ids of the CloudWatch alarms a template declares."""
    return {k for k, v in doc.get("Resources", {}).items() if v.get("Type") == _ALARM}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A recommendation template in format CfnJson lands in the caller's bucket as CloudFormation
    JSON and one in CfnYaml as CloudFormation YAML, both declaring the same recommended alarms.
    """
    rh = ctx.client("resiliencehub")
    s3 = ctx.client("s3")
    ddb = ctx.client("dynamodb")

    policy_arn = rh.create_resiliency_policy(
        policyName=ctx.unique_name("sim2real-rhtpl-pol-"),
        tier="NonCritical",
        policy={d: {"rtoInSecs": 3600, "rpoInSecs": 3600} for d in ("AZ", "Hardware", "Software")},
        tags={"sim2real": CHECK},
    )["policy"]["policyArn"]
    ctx.on_cleanup(lambda p=policy_arn: _delete_policy(rh, p))
    _assert_arn(ctx, policy_arn, "resiliency-policy")

    bucket = ctx.unique_name("sim2real-rhtpl-").lower()
    params = {"Bucket": bucket}
    # us-east-1 is the one Region where S3 takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    table = ctx.unique_name("sim2real-rhtpl-tbl-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _delete_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    app_arn = rh.create_app(
        name=ctx.unique_name("sim2real-rhtpl-app-"), policyArn=policy_arn, tags={"sim2real": CHECK}
    )["app"]["appArn"]
    ctx.on_cleanup(lambda a=app_arn: _delete_app(rh, a, 50.0))
    _assert_arn(ctx, app_arn, "app")

    component = ctx.unique_name("sim2real-db-")
    _free_draft(lambda: rh.create_app_version_app_component(
        appArn=app_arn, name=component, type=_DATABASE
    ))
    _free_draft(lambda: rh.create_app_version_resource(
        appArn=app_arn,
        resourceName=ctx.unique_name("sim2real-tbl-"),
        logicalResourceId={"identifier": table},
        physicalResourceId=table,
        resourceType="AWS::DynamoDB::Table",
        appComponents=[component],
        awsRegion=ctx.region,
        awsAccountId=ctx.account,
    ))
    resolution = _free_draft(lambda: rh.resolve_app_version_resources(
        appArn=app_arn, appVersion="draft"
    ))["resolutionId"]
    assert isinstance(resolution, str) and resolution, (
        f"ResolveAppVersionResources answered resolutionId {resolution!r}"
    )
    deadline = time.monotonic() + _wait_s(ctx, 180.0, 30.0)
    while True:
        status = rh.describe_app_version_resources_resolution_status(
            appArn=app_arn, appVersion="draft", resolutionId=resolution
        )["status"]
        if status in ("Success", "Failed") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "Success", f"resolving the draft ended {status!r}, expected 'Success'"
    _free_draft(lambda: rh.publish_app_version(appArn=app_arn))

    assessment_arn = rh.start_app_assessment(
        appArn=app_arn, appVersion="release",
        assessmentName=ctx.unique_name("sim2real-rhtpl-asmt-"), tags={"sim2real": CHECK},
    )["assessment"]["assessmentArn"]
    _assert_arn(ctx, assessment_arn, "app-assessment")
    deadline = time.monotonic() + _wait_s(ctx, 600.0, 30.0)
    while True:
        assessment = rh.describe_app_assessment(assessmentArn=assessment_arn)["assessment"]
        if assessment["assessmentStatus"] in ("Success", "Failed") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert assessment["assessmentStatus"] == "Success", (
        f"the assessment ended {assessment['assessmentStatus']!r}: {assessment.get('message')!r}"
    )

    recommended = []
    token = None
    while True:
        kw = {"assessmentArn": assessment_arn}
        if token:
            kw["nextToken"] = token
        page = rh.list_alarm_recommendations(**kw)
        recommended.extend(r["recommendationId"] for r in page.get("alarmRecommendations", []))
        token = page.get("nextToken")
        if not token:
            break
    assert recommended, "the assessment of an app holding a DynamoDB table recommended no alarm"

    rendered = {}
    for fmt in ("CfnJson", "CfnYaml"):
        template_arn = rh.create_recommendation_template(
            assessmentArn=assessment_arn,
            name=ctx.unique_name(f"sim2real-{fmt.lower()}-"),
            format=fmt,
            recommendationTypes=["Alarm"],
            recommendationIds=recommended,
            bucketName=bucket,
            tags={"sim2real": CHECK},
        )["recommendationTemplate"]["recommendationTemplateArn"]
        ctx.on_cleanup(lambda t=template_arn: _delete_listed_template(rh, assessment_arn, t))
        _assert_arn(ctx, template_arn, "recommendation-template")
        row = _settled_template(rh, assessment_arn, template_arn, _wait_s(ctx, 300.0, 30.0))
        assert row["status"] == "Success", f"the {fmt} template ended {row['status']!r}: {row!r}"
        assert row["format"] == fmt, f"the {fmt} template lists format {row['format']!r}"
        location = row.get("templatesLocation", {})
        assert location.get("bucket") == bucket, (
            f"the {fmt} template was written to {location!r}, not the bucket the request named"
        )
        bodies = _template_bodies(s3, location)
        assert bodies, f"no alarm template folder under the {fmt} template's location {location!r}"
        rendered[fmt] = (template_arn, bodies)

    assert rendered["CfnJson"][0] != rendered["CfnYaml"][0], (
        "the CfnJson and CfnYaml requests answered the same recommendation template ARN"
    )
    json_docs = []
    for key, text in rendered["CfnJson"][1].items():
        try:
            json_docs.append(json.loads(text))
        except ValueError as exc:
            raise AssertionError(
                f"the CfnJson object {key!r} is not JSON ({exc}); it begins {text[:160]!r}"
            ) from None
    yaml_texts = list(rendered["CfnYaml"][1].values())
    for key, text in rendered["CfnYaml"][1].items():
        try:
            json.loads(text)
        except ValueError:
            continue
        raise AssertionError(
            f"the CfnYaml object {key!r} parses as JSON, expected YAML text; the template's "
            f"objects are {sorted(rendered['CfnYaml'][1])!r}"
        )
    yaml_docs = [yaml.load(text, Loader=_CfnLoader) for text in yaml_texts]

    for fmt, docs in (("CfnJson", json_docs), ("CfnYaml", yaml_docs)):
        for doc in docs:
            assert doc.get("AWSTemplateFormatVersion") == "2010-09-09", (
                f"a {fmt} template declares AWSTemplateFormatVersion "
                f"{doc.get('AWSTemplateFormatVersion')!r}, expected '2010-09-09'"
            )
    json_alarms = set().union(*(_alarm_ids(d) for d in json_docs))
    yaml_alarms = set().union(*(_alarm_ids(d) for d in yaml_docs))
    assert json_alarms, "the CfnJson template declares no CloudWatch alarm"
    assert json_alarms == yaml_alarms, (
        f"the two formats declare different alarms: JSON only "
        f"{sorted(json_alarms - yaml_alarms)!r}, YAML only {sorted(yaml_alarms - json_alarms)!r}"
    )

    for fmt, (template_arn, _bodies) in rendered.items():
        deleted = rh.delete_recommendation_template(recommendationTemplateArn=template_arn)
        assert deleted["recommendationTemplateArn"] == template_arn, (
            f"deleting the {fmt} template answered for a different template"
        )
        deadline = time.monotonic() + _wait_s(ctx, 120.0, 30.0)
        while _template_row(rh, assessment_arn, template_arn):
            assert time.monotonic() < deadline, f"the deleted {fmt} template still lists"
            time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
