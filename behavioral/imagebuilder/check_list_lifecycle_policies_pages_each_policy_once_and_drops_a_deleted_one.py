"""list-lifecycle-policies-pages-each-policy-once-and-drops-a-deleted-one."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-lifecycle-policies-pages-each-policy-once-and-drops-a-deleted-one"
GROUP = "pagination"
SERVICES = ["imagebuilder"]

_ROLE_POLICY = "EC2ImageBuilderLifecycleExecutionPolicy"


def _role_policy_document(ctx) -> str:
    """The statements of the AWS-managed EC2ImageBuilderLifecycleExecutionPolicy policy, as an inline policy."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Ec2ImagePermission",
                "Effect": "Allow",
                "Action": [
                    "ec2:EnableImage",
                    "ec2:DeregisterImage",
                    "ec2:EnableImageDeprecation",
                    "ec2:DescribeImageAttribute",
                    "ec2:DisableImage",
                    "ec2:DisableImageDeprecation"
                ],
                "Resource": "arn:aws:ec2:*::image/*",
                "Condition": {
                    "StringEquals": {
                        "aws:ResourceTag/CreatedBy": "EC2 Image Builder"
                    }
                }
            },
            {
                "Sid": "EC2DeleteSnapshotPermission",
                "Effect": "Allow",
                "Action": "ec2:DeleteSnapshot",
                "Resource": "arn:aws:ec2:*::snapshot/*",
                "Condition": {
                    "StringEquals": {
                        "aws:ResourceTag/CreatedBy": "EC2 Image Builder"
                    }
                }
            },
            {
                "Sid": "EC2TagsPermission",
                "Effect": "Allow",
                "Action": [
                    "ec2:DeleteTags",
                    "ec2:CreateTags"
                ],
                "Resource": [
                    "arn:aws:ec2:*::snapshot/*",
                    "arn:aws:ec2:*::image/*"
                ],
                "Condition": {
                    "StringEquals": {
                        "aws:RequestTag/DeprecatedBy": "EC2 Image Builder",
                        "aws:ResourceTag/CreatedBy": "EC2 Image Builder"
                    },
                    "ForAllValues:StringEquals": {
                        "aws:TagKeys": "DeprecatedBy"
                    }
                }
            },
            {
                "Sid": "ECRImagePermission",
                "Effect": "Allow",
                "Action": [
                    "ecr:BatchGetImage",
                    "ecr:BatchDeleteImage"
                ],
                "Resource": "arn:aws:ecr:*:*:repository/*",
                "Condition": {
                    "StringEquals": {
                        "ecr:ResourceTag/LifecycleExecutionAccess": "EC2 Image Builder"
                    }
                }
            },
            {
                "Sid": "ImageBuilderEC2TagServicePermission",
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeImages",
                    "tag:GetResources",
                    "imagebuilder:DeleteImage"
                ],
                "Resource": "*"
            }
        ]
    }).replace("arn:aws:", f"arn:{partition}:")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; raises itself if it succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


_MISSING_HEAD = "The following required resource 'LifecyclePolicy' cannot be found: '"
_MISSING_TAIL = "'."
_POLICY_ARN = re.compile(r"arn:aws[a-z-]*:imagebuilder:[a-z0-9-]+:[0-9]{12}:lifecycle-policy/[a-z0-9-]+")


def _assert_missing(got, what: str) -> None:
    """A not-found refusal whose message names a lifecycle-policy ARN between fixed text."""
    code, message = got
    assert code == "ResourceNotFoundException", f"{what} gave {code!r}"
    assert message.startswith(_MISSING_HEAD) and message.endswith(_MISSING_TAIL), (
        f"{what} gave a not-found message of another shape"
    )
    named = message[len(_MISSING_HEAD) : -len(_MISSING_TAIL)]
    assert _POLICY_ARN.fullmatch(named), f"{what} named no lifecycle-policy ARN in its message"


def _role(ctx, iam, name: str) -> str:
    """An Image Builder lifecycle execution role owned by this check."""
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "imagebuilder.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    })
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=trust, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_ROLE_POLICY,
                        PolicyDocument=_role_policy_document(ctx))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_ROLE_POLICY), "NoSuchEntity"
    ))
    return arn


def _new_policy(ib, name: str, role_arn: str) -> str:
    """A DISABLED AMI lifecycle policy; retried while IAM has not yet shown Image Builder the role."""
    wait = 2.0
    attempt = 1
    while True:
        try:
            return ib.create_lifecycle_policy(
                name=name,
                executionRole=role_arn,
                resourceType="AMI_IMAGE",
                policyDetails=[{
                    "action": {"type": "DEPRECATE"},
                    "filter": {"type": "AGE", "value": 30, "unit": "DAYS"},
                }],
                resourceSelection={"tagMap": {"sim2real-retire": name}},
                status="DISABLED",
                clientToken=str(uuid.uuid4()),
                tags={"sim2real": CHECK},
            )["lifecyclePolicyArn"]
        except ClientError as exc:
            if attempt >= 10 or "'executionRole' is not valid" not in exc.response["Error"].get("Message", ""):
                raise
        time.sleep(wait)
        wait = min(wait * 1.5, 10.0)
        attempt += 1


def _gone(ib, arn: str) -> None:
    """Delete a policy and poll until GetLifecyclePolicy no longer finds it."""
    try:
        ib.delete_lifecycle_policy(lifecyclePolicyArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 60
    while True:
        try:
            ib.get_lifecycle_policy(lifecyclePolicyArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("a deleted lifecycle policy still read back after 60 s")
        time.sleep(2)


def _walk(ib, names: list[str]) -> list[list[str]]:
    """Every page of ListLifecyclePolicies filtered to ``names``, one item per page."""
    pages, token = [], None
    for _ in range(10):
        request = {"filters": [{"name": "name", "values": names}], "maxResults": 1}
        if token:
            request["nextToken"] = token
        answer = ib.list_lifecycle_policies(**request)
        pages.append([p["name"] for p in answer["lifecyclePolicySummaryList"]])
        token = answer.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListLifecyclePolicies was still paging after 10 pages: {pages!r}")


def _until(ib, names: list[str], want: set[str]) -> list[list[str]]:
    """Walk the listing until the names it yields are exactly ``want``."""
    deadline = time.monotonic() + 90
    while True:
        pages = _walk(ib, names)
        if {n for page in pages for n in page} == want:
            return pages
        if time.monotonic() > deadline:
            raise AssertionError(f"the filtered listing never settled on {sorted(want)!r}: {pages!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLifecyclePolicies pages the policies a filter selects one per page, each exactly once,
    until a final page with no nextToken; a deleted policy leaves the listing and its ARN is gone.
    """
    ib = ctx.client("imagebuilder")
    iam = ctx.client("iam")
    stem = ctx.unique_name("sim2real-lcp-page-")
    role_arn = _role(ctx, iam, stem)

    names = [f"{stem}-a", f"{stem}-b"]
    arns = {}
    for name in names:
        arns[name] = _new_policy(ib, name, role_arn)
        ctx.on_cleanup(lambda a=arns[name]: _gone(ib, a))

    pages = _until(ib, names, set(names))
    flat = [n for page in pages for n in page]
    assert all(len(page) <= 1 for page in pages), f"maxResults=1 returned a larger page: {pages!r}"
    assert sorted(flat) == sorted(names), f"the pages repeated or lost a policy: {pages!r}"

    doomed, kept = names
    ib.delete_lifecycle_policy(lifecyclePolicyArn=arns[doomed])
    after = _until(ib, names, {kept})
    assert [n for page in after for n in page] == [kept], f"after the delete the pages were {after!r}"

    _assert_missing(
        _refusal(lambda: ib.get_lifecycle_policy(lifecyclePolicyArn=arns[doomed])), "reading the deleted policy"
    )
    _assert_missing(
        _refusal(lambda: ib.delete_lifecycle_policy(lifecyclePolicyArn=arns[doomed])), "deleting the policy again"
    )

    live = ib.get_lifecycle_policy(lifecyclePolicyArn=arns[kept])["lifecyclePolicy"]
    assert (live["name"], live["status"]) == (kept, "DISABLED"), (
        f"the surviving policy read back as status {live['status']!r}, name kept: {live['name'] == kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
