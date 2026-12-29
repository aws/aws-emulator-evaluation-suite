"""alarm-recommendations-target-the-assessed-resources."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alarm-recommendations-target-the-assessed-resources"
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


def _bucket(ctx, s3, label: str) -> str:
    """A fresh bucket whose cleanup empties it first, since the service may write into it."""
    name = ctx.unique_name(f"sim2real-rh-alarm-{label}-")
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
    return name


def _alarm_recommendations(rh, assessment_arn: str) -> list[dict]:
    found, token = [], None
    while True:
        kw = {"assessmentArn": assessment_arn}
        if token:
            kw["nextToken"] = token
        page = rh.list_alarm_recommendations(**kw)
        found.extend(page["alarmRecommendations"])
        token = page.get("nextToken")
        if not token:
            return found


def _templates(rh, assessment_arn: str) -> list[dict]:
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


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An assessment's alarm recommendations name only the app's components and target the very
    bucket and topic mapped into them, in this account and Region; a template built from one
    chosen recommendation lists only that one in its manifest and renders one alarm, on that bucket.
    """
    rh = ctx.client("resiliencehub")
    s3 = ctx.client("s3")
    sns = ctx.client("sns")
    labels = {"sim2real": CHECK}

    policy_arn = rh.create_resiliency_policy(
        policyName=ctx.unique_name("sim2real-rh-alarm-pol-"), tier="NonCritical", tags=labels,
        policy={d: {"rtoInSecs": 7200, "rpoInSecs": 7200} for d in ("AZ", "Hardware", "Software")},
    )["policy"]["policyArn"]
    ctx.on_cleanup(_teardown(lambda p=policy_arn: rh.delete_resiliency_policy(policyArn=p),
                             "ResourceNotFoundException"))
    _shaped(ctx, policy_arn, "resiliency-policy")
    app_arn = rh.create_app(name=ctx.unique_name("sim2real-rh-alarm-"), policyArn=policy_arn,
                            tags=labels)["app"]["appArn"]
    ctx.on_cleanup(_teardown(lambda a=app_arn: rh.delete_app(appArn=a, forceDelete=True),
                             "ResourceNotFoundException"))
    _shaped(ctx, app_arn, "app")

    data_bucket = _bucket(ctx, s3, "data")
    out_bucket = _bucket(ctx, s3, "out")
    topic_name = ctx.unique_name("sim2real-rh-alarm-t-")
    topic_arn = sns.create_topic(Name=topic_name,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic_arn: sns.delete_topic(TopicArn=t), "NotFound"))
    topic_form = rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}"
    assert re.fullmatch(topic_form, topic_arn), (
        "CreateTopic answered a TopicArn that is not this Region and account's ARN for the name sent"
    )

    _when_draft_free(lambda: rh.create_app_version_resource(
        appArn=app_arn, appComponents=["store"], resourceType="AWS::S3::Bucket",
        logicalResourceId={"identifier": "data"}, physicalResourceId=data_bucket,
        resourceName="data", awsRegion=ctx.region, awsAccountId=ctx.account))
    _when_draft_free(lambda: rh.create_app_version_resource(
        appArn=app_arn, appComponents=["notify"], resourceType="AWS::SNS::Topic",
        logicalResourceId={"identifier": "alerts"}, physicalResourceId=topic_arn,
        resourceName="alerts"))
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
    published = _when_draft_free(lambda: rh.publish_app_version(appArn=app_arn))["identifier"]
    assert type(published) is int and published >= 1, (
        f"PublishAppVersion returned identifier {published!r}, expected a positive integer"
    )
    version = str(published)

    assessment_arn = rh.start_app_assessment(
        appArn=app_arn, appVersion="release", tags=labels,
        assessmentName=ctx.unique_name("sim2real-rh-alarm-a-"))["assessment"]["assessmentArn"]
    ctx.on_cleanup(_teardown(lambda a=assessment_arn: rh.delete_app_assessment(assessmentArn=a),
                             "ResourceNotFoundException"))
    _shaped(ctx, assessment_arn, "app-assessment")
    assessment = _until(
        ctx, lambda: rh.describe_app_assessment(assessmentArn=assessment_arn)["assessment"],
        lambda a: a["assessmentStatus"] in ("Success", "Failed"), "the assessment")
    assert assessment["assessmentStatus"] == "Success", (
        f"the assessment ended {assessment['assessmentStatus']!r}: {assessment.get('message')!r}")

    components = {c["name"] for c in rh.list_app_version_app_components(
        appArn=app_arn, appVersion=version)["appComponents"]}
    assert {"store", "notify"} <= components, f"the published version holds {sorted(components)!r}"

    recs = _alarm_recommendations(rh, assessment_arn)
    ids = [r["recommendationId"] for r in recs]
    assert ids and len(set(ids)) == len(ids), f"recommendation ids are empty or repeat: {ids!r}"
    assert all(re.fullmatch(_UUID, i) for i in ids), "a recommendation id is not a lower-case UUID"
    named = {n for r in recs for n in r["appComponentNames"]}
    assert named <= components, (
        f"alarm recommendations name components {sorted(named - components)!r} the app lacks")

    targets = {"store": (data_bucket, "s3:alarm:"), "notify": (topic_arn, "sns:alarm:")}
    for component, (resource, ref_prefix) in targets.items():
        mine = [r for r in recs if component in r["appComponentNames"]]
        assert mine, f"no alarm is recommended for the {component!r} component"
        for rec in mine:
            assert rec["referenceId"].startswith(ref_prefix), (
                f"{component!r} carries referenceId {rec['referenceId']!r}, expected {ref_prefix!r}")
            spots = {(i["resourceId"], i["targetAccountId"], i["targetRegion"]) for i in rec["items"]}
            assert spots == {(resource, ctx.account, ctx.region)}, (
                f"{rec['name']!r} on {component!r} targets {len(spots)} resource(s), not only the "
                "one mapped into that component in this account and Region")
            assert rec["recommendationStatus"] == "NotImplemented", (
                f"{rec['name']!r} reads {rec['recommendationStatus']!r} though no alarm exists")

    chosen = next(r for r in recs if "store" in r["appComponentNames"])
    name = ctx.unique_name("sim2real-rh-alarm-rt-")
    template_arn = rh.create_recommendation_template(
        assessmentArn=assessment_arn, name=name, format="CfnJson", recommendationTypes=["Alarm"],
        recommendationIds=[chosen["recommendationId"]], bucketName=out_bucket, tags=labels,
    )["recommendationTemplate"]["recommendationTemplateArn"]
    ctx.on_cleanup(lambda t=template_arn: _drop_template(rh, assessment_arn, t))
    _shaped(ctx, template_arn, "recommendation-template")
    done = _until(
        ctx, lambda: [t for t in _templates(rh, assessment_arn)
                      if t["recommendationTemplateArn"] == template_arn],
        lambda ts: bool(ts) and ts[0]["status"] in ("Success", "Failed"), "the template")[0]
    assert done["status"] == "Success", f"the template ended {done['status']!r}: {done.get('message')!r}"
    assert done["recommendationIds"] == [chosen["recommendationId"]], (
        f"the template records {len(done.get('recommendationIds', []))} recommendation id(s), "
        "expected only the one chosen")

    prefix = done["templatesLocation"]["prefix"]
    keys = [o["Key"] for p in s3.get_paginator("list_objects_v2").paginate(
        Bucket=out_bucket, Prefix=prefix) for o in p.get("Contents", [])]
    manifest = json.loads(s3.get_object(Bucket=out_bucket, Key=f"{prefix}manifest.json")["Body"].read())
    assert [r["id"] for r in manifest["recommendations"]] == [chosen["recommendationId"]], (
        f"manifest.json lists {len(manifest['recommendations'])} recommendation(s), expected the chosen one")
    alarm_keys = [k for k in keys if k.startswith(f"{prefix}alarm/") and k.endswith(".json")]
    assert len(alarm_keys) == 1, f"expected one alarm template under the prefix, found {keys!r}"
    body = json.loads(s3.get_object(Bucket=out_bucket, Key=alarm_keys[0])["Body"].read())
    alarms = [r["Properties"] for r in body["Resources"].values()
              if r["Type"] == "AWS::CloudWatch::Alarm"]
    assert len(alarms) == 1, f"the rendered template declares {len(alarms)} alarm(s), expected 1"
    dims = {d["Name"]: d["Value"] for d in alarms[0]["Dimensions"]}
    assert alarms[0]["Namespace"] == "AWS/S3" and dims.get("BucketName") == data_bucket, (
        f"the rendered alarm watches namespace {alarms[0]['Namespace']!r} with dimensions "
        f"{sorted(dims)!r}, not the mapped bucket")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
