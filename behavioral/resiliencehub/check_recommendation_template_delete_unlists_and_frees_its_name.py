"""recommendation-template-delete-unlists-and-frees-its-name."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recommendation-template-delete-unlists-and-frees-its-name"
GROUP = "recommendations"
SERVICES = ["resiliencehub"]

_BUSY = "currently being modified"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _shaped(ctx, arn: str, kind: str) -> str:
    """Assert arn is this Region and account's Resilience Hub ARN of kind/<uuid>; return it."""
    form = rf"arn:[^:]+:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:{kind}/{_UUID}"
    assert re.fullmatch(form, arn), (
        f"a {kind} ARN of length {len(arn)} is outside the form {kind}/<uuid> under this Region "
        "and account"
    )
    return arn


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless the delete succeeded or the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _when_draft_free(fn, attempts: int = 10):
    """Call fn, waiting out the ConflictException a draft answers while its last edit settles."""
    delay = 1.0
    for _ in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Code") != "ConflictException" or _BUSY not in err.get("Message", ""):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"the draft stayed busy through {attempts} attempts")


def _until(ctx, read, done, what: str, margin: float = 60.0):
    """Re-read until done(value) holds; raise naming what never settled."""
    value = read()
    while not done(value):
        if (ctx.time_left() or 900.0) < margin:
            raise AssertionError(f"{what} had not settled when the budget ran out: {value!r}")
        time.sleep(2)
        value = read()
    return value


def _templates(rh, assessment_arn: str) -> list[dict]:
    """Every recommendation template the assessment lists, across all pages."""
    found, token = [], None
    while True:
        kw = {"assessmentArn": assessment_arn}
        if token:
            kw["nextToken"] = token
        page = rh.list_recommendation_templates(**kw)
        found.extend(page["recommendationTemplates"])
        token = page.get("nextToken")
        if not token:
            return found


def _drop_template(rh, assessment_arn: str, template_arn: str) -> None:
    """Delete the template while the assessment still lists it; once unlisted it is gone."""
    if any(t["recommendationTemplateArn"] == template_arn for t in _templates(rh, assessment_arn)):
        rh.delete_recommendation_template(recommendationTemplateArn=template_arn)


def _finished(ctx, rh, assessment_arn: str, template_arn: str) -> dict:
    rows = _until(
        ctx, lambda: [t for t in _templates(rh, assessment_arn)
                      if t["recommendationTemplateArn"] == template_arn],
        lambda ts: bool(ts) and ts[0]["status"] in ("Success", "Failed"), "the template")
    assert rows[0]["status"] == "Success", (
        f"the template ended {rows[0]['status']!r}: {rows[0].get('message')!r}")
    return rows[0]


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A recommendation template writes its artifacts under app/template in the named bucket;
    deleting it answers Success and drops it from the assessment's templates for good, and its
    name then mints a new template with a different ARN.
    """
    rh = ctx.client("resiliencehub")
    s3 = ctx.client("s3")
    labels = {"sim2real": CHECK}

    policy_arn = rh.create_resiliency_policy(
        policyName=ctx.unique_name("sim2real-rh-tpl-pol-"), tier="NonCritical", tags=labels,
        policy={d: {"rtoInSecs": 7200, "rpoInSecs": 7200} for d in ("AZ", "Hardware", "Software")},
    )["policy"]["policyArn"]
    ctx.on_cleanup(_teardown(lambda p=policy_arn: rh.delete_resiliency_policy(policyArn=p),
                             "ResourceNotFoundException"))
    _shaped(ctx, policy_arn, "resiliency-policy")
    app_name = ctx.unique_name("sim2real-rh-tpl-")
    app_arn = rh.create_app(name=app_name, policyArn=policy_arn, tags=labels)["app"]["appArn"]
    ctx.on_cleanup(_teardown(lambda a=app_arn: rh.delete_app(appArn=a, forceDelete=True),
                             "ResourceNotFoundException"))
    _shaped(ctx, app_arn, "app")

    buckets = []
    for label in ("data", "out"):
        name = ctx.unique_name(f"sim2real-rh-tpl-{label}-")
        create = {"Bucket": name}
        if ctx.region != "us-east-1":
            create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
        s3.create_bucket(**create)

        def _empty_and_delete(b=name) -> None:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=b):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=b, Key=obj["Key"])
            s3.delete_bucket(Bucket=b)

        ctx.on_cleanup(_teardown(_empty_and_delete, "NoSuchBucket"))
        buckets.append(name)
    data_bucket, out_bucket = buckets

    _when_draft_free(lambda: rh.create_app_version_resource(
        appArn=app_arn, appComponents=["store"], resourceType="AWS::S3::Bucket",
        logicalResourceId={"identifier": "data"}, physicalResourceId=data_bucket,
        resourceName="data", awsRegion=ctx.region, awsAccountId=ctx.account))
    rid = _when_draft_free(
        lambda: rh.resolve_app_version_resources(appArn=app_arn, appVersion="draft"))["resolutionId"]
    assert isinstance(rid, str) and rid != "" and len(rid) <= 255, (
        f"ResolveAppVersionResources returned a resolutionId of {type(rid).__name__} length "
        f"{len(rid) if isinstance(rid, str) else '-'}, not a string of 1 to 255 characters"
    )
    resolution = _until(
        ctx, lambda: rh.describe_app_version_resources_resolution_status(
            appArn=app_arn, appVersion="draft", resolutionId=rid)["status"],
        lambda s: s in ("Success", "Failed"), "the draft's resolution")
    assert resolution == "Success", f"the draft's resolution ended {resolution!r}"
    _when_draft_free(lambda: rh.publish_app_version(appArn=app_arn))

    assessment_arn = rh.start_app_assessment(
        appArn=app_arn, appVersion="release", tags=labels,
        assessmentName=ctx.unique_name("sim2real-rh-tpl-a-"))["assessment"]["assessmentArn"]
    ctx.on_cleanup(_teardown(lambda a=assessment_arn: rh.delete_app_assessment(assessmentArn=a),
                             "ResourceNotFoundException"))
    _shaped(ctx, assessment_arn, "app-assessment")
    assessment = _until(
        ctx, lambda: rh.describe_app_assessment(assessmentArn=assessment_arn)["assessment"],
        lambda a: a["assessmentStatus"] in ("Success", "Failed"), "the assessment")
    assert assessment["assessmentStatus"] == "Success", (
        f"the assessment ended {assessment['assessmentStatus']!r}: {assessment.get('message')!r}")

    template_name = ctx.unique_name("sim2real-rh-tpl-rt-")
    request = {"assessmentArn": assessment_arn, "name": template_name, "format": "CfnJson",
               "recommendationTypes": ["Alarm"], "bucketName": out_bucket, "tags": labels}
    first_arn = rh.create_recommendation_template(**request)["recommendationTemplate"][
        "recommendationTemplateArn"]
    ctx.on_cleanup(lambda t=first_arn: _drop_template(rh, assessment_arn, t))
    _shaped(ctx, first_arn, "recommendation-template")
    first = _finished(ctx, rh, assessment_arn, first_arn)
    location = first["templatesLocation"]
    assert location == {"bucket": out_bucket, "prefix": f"{app_name}/{template_name}/"}, (
        f"the template was written to {location!r}, expected the named bucket under "
        "<app name>/<template name>/")
    manifest = json.loads(s3.get_object(
        Bucket=out_bucket, Key=f"{location['prefix']}manifest.json")["Body"].read())
    assert manifest["recommendationTemplateArn"] == first_arn, (
        "the written manifest.json names another template than the one created")
    assert manifest["recommendationTemplateName"] == template_name, (
        f"the manifest names template {manifest['recommendationTemplateName']!r}")

    deleted = rh.delete_recommendation_template(recommendationTemplateArn=first_arn)
    assert (deleted["recommendationTemplateArn"], deleted["status"]) == (first_arn, "Success"), (
        f"the delete answered status {deleted['status']!r} for "
        f"{'the same' if deleted['recommendationTemplateArn'] == first_arn else 'another'} ARN")
    left = _until(
        ctx, lambda: [t["recommendationTemplateArn"] for t in _templates(rh, assessment_arn)],
        lambda arns: first_arn not in arns, "the deleted template's removal")
    assert left == [], f"the assessment still lists {len(left)} template(s) after the delete"

    second_arn = rh.create_recommendation_template(**request)["recommendationTemplate"][
        "recommendationTemplateArn"]
    ctx.on_cleanup(lambda t=second_arn: _drop_template(rh, assessment_arn, t))
    _shaped(ctx, second_arn, "recommendation-template")
    assert second_arn != first_arn, "the reused name brought the deleted template's ARN back"
    second = _finished(ctx, rh, assessment_arn, second_arn)
    assert second["name"] == template_name, f"the new template is named {second['name']!r}"
    listed = [t["recommendationTemplateArn"] for t in _templates(rh, assessment_arn)]
    assert listed == [second_arn], (
        f"the assessment lists {len(listed)} template(s); expected only the new one, never the "
        "deleted one")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
