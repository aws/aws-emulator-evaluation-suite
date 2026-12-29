"""resource-drifts-page-by-max-results-after-source-stack-grows."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-drifts-page-by-max-results-after-source-stack-grows"
GROUP = "drift"
SERVICES = ["resiliencehub", "cloudformation", "s3"]

_EDITING = "AppVersionModel is currently being modified"
_ADDED = ("LaterBucketOne", "LaterBucketTwo")


def _bucket(tag_value: str) -> dict:
    return {
        "Type": "AWS::S3::Bucket",
        "Properties": {"Tags": [{"Key": "sim2real", "Value": tag_value}]},
    }


def _template(logical_ids) -> str:
    """A stack of empty, tagged buckets, one per logical id."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {lid: _bucket(CHECK) for lid in logical_ids},
    })


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """A poll deadline: ``cap_s``, cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, max(left - reserve_s, left / 2)))


def _stack_status(cfn, name: str, budget_s: float) -> str:
    """Poll the stack until its status is terminal (no *_IN_PROGRESS) and return it."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS") and status != "REVIEW_IN_PROGRESS":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_stack(cfn, name: str, budget_s: float) -> None:
    """Delete the stack and wait for DELETE_COMPLETE."""
    try:
        cfn.delete_stack(StackName=name)
        status = _stack_status(cfn, name, budget_s)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "ValidationError" and err.get("Message") == (
            f"Stack with id {name} does not exist"
        ):
            return
        raise
    assert status == "DELETE_COMPLETE", f"stack delete ended {status!r}"


def _assert_rh_arn(ctx, arn: str, kind: str) -> None:
    """``arn`` is a Resilience Hub ARN of resource type ``kind`` in the caller's Region and account."""
    pattern = rf"arn:[^:]+:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:{kind}/[0-9a-f-]{{36}}"
    assert re.fullmatch(pattern, arn), f"expected a {kind} ARN of this account, got {arn!r}"


def _between_edits(call, attempts: int = 10):
    """Run ``call``, retrying only the draft's own edit-in-progress conflict."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ConflictException" or _EDITING not in err.get("Message", ""):
                raise
            if attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError("unreachable")


def _remove_app(rh, app_arn: str, budget_s: float) -> None:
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


def _remove_policy(rh, policy_arn: str, attempts: int = 5) -> None:
    """Delete the policy, backing off while a just-deleted app still holds it."""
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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After a published app's source stack gains two resources, an assessment lists both as Added
    drifts, and ListAppAssessmentResourceDrifts with maxResults 1 pages them out one per token.
    """
    rh = ctx.client("resiliencehub")
    cfn = ctx.client("cloudformation")

    policy_arn = rh.create_resiliency_policy(
        policyName=ctx.unique_name("sim2real-rhdrift-pol-"),
        tier="NonCritical",
        policy={d: {"rtoInSecs": 3600, "rpoInSecs": 3600} for d in ("AZ", "Hardware", "Software")},
        tags={"sim2real": CHECK},
    )["policy"]["policyArn"]
    ctx.on_cleanup(lambda p=policy_arn: _remove_policy(rh, p))
    _assert_rh_arn(ctx, policy_arn, "resiliency-policy")

    stack = ctx.unique_name("sim2real-rhdrift-")
    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_template(["FirstBucket"]),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda s=stack_id: _delete_stack(cfn, s, 50.0))
    stack_form = (
        rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/{re.escape(stack)}/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    )
    assert re.fullmatch(stack_form, stack_id), f"CreateStack answered a stack id {stack_id!r}"
    created = _stack_status(cfn, stack, _budget(ctx, 300.0, 30.0))
    assert created == "CREATE_COMPLETE", f"the source stack ended {created!r}"

    app_arn = rh.create_app(
        name=ctx.unique_name("sim2real-rhdrift-app-"), policyArn=policy_arn,
        tags={"sim2real": CHECK},
    )["app"]["appArn"]
    ctx.on_cleanup(lambda a=app_arn: _remove_app(rh, a, 50.0))
    _assert_rh_arn(ctx, app_arn, "app")

    _between_edits(lambda: rh.import_resources_to_draft_app_version(
        appArn=app_arn, sourceArns=[stack_id]
    ))
    deadline = time.monotonic() + _budget(ctx, 300.0, 30.0)
    while True:
        imported = rh.describe_draft_app_version_resources_import_status(appArn=app_arn)
        if imported["status"] in ("Success", "Failed") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert imported["status"] == "Success", (
        f"importing the stack ended {imported['status']!r}: {imported.get('errorMessage')!r}"
    )
    resolution = _between_edits(lambda: rh.resolve_app_version_resources(
        appArn=app_arn, appVersion="draft"
    ))["resolutionId"]
    assert isinstance(resolution, str) and resolution, (
        f"ResolveAppVersionResources answered resolutionId {resolution!r}"
    )
    deadline = time.monotonic() + _budget(ctx, 300.0, 30.0)
    while True:
        resolved = rh.describe_app_version_resources_resolution_status(
            appArn=app_arn, appVersion="draft", resolutionId=resolution
        )["status"]
        if resolved in ("Success", "Failed") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert resolved == "Success", f"resolving the imported draft ended {resolved!r}"
    _between_edits(lambda: rh.publish_app_version(appArn=app_arn))

    cfn.update_stack(StackName=stack, TemplateBody=_template(["FirstBucket", *_ADDED]))
    updated = _stack_status(cfn, stack, _budget(ctx, 300.0, 30.0))
    assert updated == "UPDATE_COMPLETE", f"growing the source stack ended {updated!r}"

    assessment_arn = rh.start_app_assessment(
        appArn=app_arn, appVersion="release",
        assessmentName=ctx.unique_name("sim2real-rhdrift-asmt-"), tags={"sim2real": CHECK},
    )["assessment"]["assessmentArn"]
    _assert_rh_arn(ctx, assessment_arn, "app-assessment")
    deadline = time.monotonic() + _budget(ctx, 600.0, 30.0)
    while True:
        assessment = rh.describe_app_assessment(assessmentArn=assessment_arn)["assessment"]
        if assessment["assessmentStatus"] in ("Success", "Failed") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert assessment["assessmentStatus"] == "Success", (
        f"the assessment ended {assessment['assessmentStatus']!r}: {assessment.get('message')!r}"
    )

    whole = rh.list_app_assessment_resource_drifts(assessmentArn=assessment_arn)
    assert "nextToken" not in whole, "the default page of two drifts still carries a nextToken"
    whole_ids = sorted(
        d["resourceIdentifier"]["logicalResourceId"]["identifier"] for d in whole["resourceDrifts"]
    )
    assert whole_ids == sorted(_ADDED), (
        f"the assessment reports drifts for {whole_ids!r}, expected the added {sorted(_ADDED)!r}"
    )
    diff_types = sorted(d["diffType"] for d in whole["resourceDrifts"])
    assert diff_types == ["Added", "Added"], f"the drifts' diffType values are {diff_types!r}"

    pages, token = [], None
    while len(pages) < len(_ADDED) + 1:
        kw = {"assessmentArn": assessment_arn, "maxResults": 1}
        if token:
            kw["nextToken"] = token
        page = rh.list_app_assessment_resource_drifts(**kw)
        pages.append(page)
        token = page.get("nextToken")
        assert token is None or (isinstance(token, str) and token), (
            f"page {len(pages)} of the drift listing carried nextToken {token!r}"
        )
        if not token:
            break
    sizes = [len(p["resourceDrifts"]) for p in pages]
    assert all(size <= 1 for size in sizes), f"maxResults 1 returned pages of sizes {sizes!r}"
    assert "nextToken" in pages[0], (
        "the first page of one drift, out of two, carried no nextToken for the rest"
    )
    assert token is None, f"after {len(pages)} pages a nextToken still remained"
    paged_ids = sorted(
        d["resourceIdentifier"]["logicalResourceId"]["identifier"]
        for p in pages for d in p["resourceDrifts"]
    )
    assert paged_ids == whole_ids, (
        f"paging one at a time yielded {paged_ids!r}, expected the unpaged {whole_ids!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
