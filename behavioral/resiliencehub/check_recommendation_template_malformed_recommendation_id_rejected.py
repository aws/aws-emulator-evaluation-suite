"""recommendation-template-malformed-recommendation-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recommendation-template-malformed-recommendation-id-rejected"
GROUP = "recommendation-templates"
SERVICES = ["resiliencehub"]

_ID_RULE = ("^[0-9a-f]{8}-[0-9a-f]{4}-[0-5][0-9a-f]{3}-[089ab][0-9a-f]{3}-[0-9a-f]{12}$")
_BUSY = "AppVersionModel is currently being modified"
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_ASSESSMENT_BUDGET_S = 600.0
_RESOLVE_BUDGET_S = 240.0
_TEMPLATE_BUDGET_S = 300.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_arn(ctx, arn: str, resource: str) -> str:
    """``arn`` checked as this account's Resilience Hub ``resource``/<uuid> ARN in this Region."""
    form = (rf"arn:aws[a-z-]*:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:"
            rf"{re.escape(resource)}/{_UUID}")
    assert isinstance(arn, str) and re.fullmatch(form, arn), (
        f"a returned {resource} ARN does not have the documented form "
        f"arn:<partition>:resiliencehub:<region>:<account>:{resource}/<id>")
    return arn


def _resolution_id(value) -> str:
    """A resolution id checked against its documented 1..255-character form."""
    assert isinstance(value, str) and re.fullmatch(r"\S{1,255}", value), (
        f"ResolveAppVersionResources returned a resolutionId of "
        f"{len(value) if isinstance(value, str) else type(value).__name__} characters, "
        "expected 1 to 255 non-blank ones")
    return value


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {str(got)[:300]!r}")


def _while_unlocked(fn, attempts: int = 10):
    """Call ``fn``, waiting out the draft lock an earlier mutation of this app still holds."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            locked = err.get("Code") == "ConflictException" and _BUSY in err.get("Message", "")
            if not locked or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _poll(ctx, read, done, budget_s: float, what: str):
    """Re-read ``read()`` until ``done(value)``, within ``budget_s`` and the check's time left."""
    left = ctx.time_left()
    left = budget_s if left is None else max(5.0, min(budget_s, left - 60.0))
    deadline = time.monotonic() + left
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not finish within {left:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _delete_app(ctx, rh, app_arn: str) -> None:
    """Delete the app and wait until it reads as not found, so its policy can go after it."""
    rh.delete_app(appArn=app_arn, forceDelete=True)

    def gone() -> bool:
        try:
            rh.describe_app(appArn=app_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(ctx, gone, bool, 180.0, "the app deletion")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object in the check's own bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A bucket of the check's own in this Region, deleted with its contents at the end."""
    name = ctx.unique_name(prefix).lower()
    kw = {"Bucket": name}
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(_teardown(lambda b=name: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    return name


def _first_recommendation(rh, assessment_arn: str) -> tuple[str, str]:
    """(recommendation id, template type) of the first operational recommendation found."""
    sources = (
        ("Alarm", "list_alarm_recommendations", "alarmRecommendations"),
        ("Sop", "list_sop_recommendations", "sopRecommendations"),
        ("Test", "list_test_recommendations", "testRecommendations"),
    )
    seen = {}
    for kind, op, key in sources:
        recs = getattr(rh, op)(assessmentArn=assessment_arn).get(key, [])
        seen[kind] = len(recs)
        if recs:
            return recs[0]["recommendationId"], kind
    raise AssertionError(f"the assessment produced no operational recommendation: {seen!r}")


def _templates_named(rh, assessment_arn: str, name: str) -> list:
    """Every recommendation template of this assessment carrying ``name``."""
    found, token = [], None
    while True:
        kw = {"assessmentArn": assessment_arn, "name": name}
        if token:
            kw["nextToken"] = token
        page = rh.list_recommendation_templates(**kw)
        found += [t for t in page.get("recommendationTemplates", []) if t.get("name") == name]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A recommendation template naming a recommendation id outside the lower-case UUID rule is
    refused with ValidationException and none is created; the real id renders into the bucket.

    Reference: https://docs.aws.amazon.com/resilience-hub/latest/APIReference/API_CreateRecommendationTemplate.html
    """
    rh = ctx.client("resiliencehub")
    s3 = ctx.client("s3")

    policy_arn = rh.create_resiliency_policy(
        policyName=ctx.unique_name("sim2real-behav-rh-rtpol-"), tier="NonCritical",
        policy={d: {"rtoInSecs": 3600, "rpoInSecs": 3600} for d in ("AZ", "Hardware", "Software")},
        tags={"sim2real": CHECK})["policy"]["policyArn"]
    ctx.on_cleanup(_teardown(lambda p=policy_arn: rh.delete_resiliency_policy(policyArn=p),
                             "ResourceNotFoundException"))
    _own_arn(ctx, policy_arn, "resiliency-policy")

    assessed = _new_bucket(ctx, s3, "sim2real-behav-rh-src-")
    out_bucket = _new_bucket(ctx, s3, "sim2real-behav-rh-out-")

    app_arn = rh.create_app(name=ctx.unique_name("sim2real-behav-rh-rtapp-"),
                            policyArn=policy_arn, tags={"sim2real": CHECK})["app"]["appArn"]
    ctx.on_cleanup(_teardown(lambda a=app_arn: _delete_app(ctx, rh, a),
                             "ResourceNotFoundException"))
    _own_arn(ctx, app_arn, "app")

    component = ctx.unique_name("sim2real-store-")
    _while_unlocked(lambda: rh.create_app_version_app_component(
        appArn=app_arn, name=component, type="AWS::ResilienceHub::StorageAppComponent"))
    _while_unlocked(lambda: rh.create_app_version_resource(
        appArn=app_arn, appComponents=[component], resourceType="AWS::S3::Bucket",
        logicalResourceId={"identifier": assessed}, physicalResourceId=assessed,
        resourceName=assessed, awsRegion=ctx.region, awsAccountId=ctx.account))
    resolution = _resolution_id(_while_unlocked(lambda: rh.resolve_app_version_resources(
        appArn=app_arn, appVersion="draft"))["resolutionId"])
    _poll(ctx, lambda: rh.describe_app_version_resources_resolution_status(
        appArn=app_arn, appVersion="draft", resolutionId=resolution)["status"],
        lambda s: s == "Success", _RESOLVE_BUDGET_S, "resource resolution")
    _while_unlocked(lambda: rh.publish_app_version(appArn=app_arn))

    assessment_arn = rh.start_app_assessment(
        appArn=app_arn, appVersion="release",
        assessmentName=ctx.unique_name("sim2real-behav-rh-rtasmt-"),
        tags={"sim2real": CHECK})["assessment"]["assessmentArn"]
    _own_arn(ctx, assessment_arn, "app-assessment")
    _poll(ctx, lambda: rh.describe_app_assessment(assessmentArn=assessment_arn)["assessment"].get(
        "assessmentStatus"), lambda s: s == "Success", _ASSESSMENT_BUDGET_S, "the assessment")

    rec_id, rec_type = _first_recommendation(rh, assessment_arn)
    assert re.fullmatch(_ID_RULE, rec_id), (
        f"a listed {rec_type} recommendation id {rec_id!r} does not follow {_ID_RULE!r}")

    upper_id = rec_id.upper()
    refused_name = ctx.unique_name("sim2real-behav-rh-rtbad-")
    ctx.on_cleanup(lambda n=refused_name: [
        rh.delete_recommendation_template(recommendationTemplateArn=t["recommendationTemplateArn"])
        for t in _templates_named(rh, assessment_arn, n)])
    code, msg = _refusal(lambda: rh.create_recommendation_template(
        assessmentArn=assessment_arn, name=refused_name, bucketName=out_bucket, format="CfnJson",
        recommendationTypes=[rec_type], recommendationIds=[upper_id]))
    expected = f'[ECMA 262 regex "{_ID_RULE}" does not match input string "{upper_id}"]'
    assert (code, msg) == ("ValidationException", expected), (
        f"an upper-case recommendation id was refused with ({code!r}, {msg!r}), expected "
        f"('ValidationException', {expected!r})")
    stray = _templates_named(rh, assessment_arn, refused_name)
    assert stray == [], f"the refused request left templates {stray!r} behind"

    made = rh.create_recommendation_template(
        assessmentArn=assessment_arn, name=ctx.unique_name("sim2real-behav-rh-rtok-"),
        bucketName=out_bucket, format="CfnJson", recommendationTypes=[rec_type],
        recommendationIds=[rec_id], tags={"sim2real": CHECK})["recommendationTemplate"]
    template_arn = made["recommendationTemplateArn"]
    ctx.on_cleanup(_teardown(lambda t=template_arn: rh.delete_recommendation_template(
        recommendationTemplateArn=t), "ResourceNotFoundException"))
    _own_arn(ctx, template_arn, "recommendation-template")
    assert made.get("recommendationIds") == [rec_id], (
        f"the created template names ids {made.get('recommendationIds')!r}, expected [{rec_id!r}]")

    final = _poll(ctx, lambda: next(iter(rh.list_recommendation_templates(
        assessmentArn=assessment_arn, recommendationTemplateArn=template_arn
    ).get("recommendationTemplates", [])), {}),
        lambda t: t.get("status") == "Success", _TEMPLATE_BUDGET_S,
        "the recommendation template")
    location = final.get("templatesLocation", {})
    assert location.get("bucket") == out_bucket, (
        f"the template was written to bucket {location.get('bucket')!r}, expected the named one")

    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=out_bucket, Prefix=location.get("prefix", "")) for o in page.get("Contents", [])]
    rendered = [k for k in keys if k.endswith(".json")]
    assert rendered, f"no JSON template object under the reported prefix; objects were {keys!r}"
    doc = json.loads(s3.get_object(Bucket=out_bucket, Key=rendered[0])["Body"].read())
    assert isinstance(doc.get("Resources"), dict) and doc["Resources"], (
        f"the rendered template holds no Resources: top-level keys {sorted(doc)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
