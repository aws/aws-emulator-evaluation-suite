"""untag-key-over-128-characters-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-key-over-128-characters-rejected"
GROUP = "tagging"
SERVICES = ["lambda-microvms"]

_BASE_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_ROLE_POLICY = "read-own-code-artifact"
_IMAGE_BUILD_BUDGET_S = 600.0
_IMAGE_GONE_BUDGET_S = 240.0
_KEY_AT_LIMIT = ("sim2real-untag-" * 9)[:128]
_KEY_OVER_LIMIT = _KEY_AT_LIMIT + "x"
_KEY_PATTERN = "([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*)"


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _code_zip() -> bytes:
    """A build context whose guest only idles; no package is installed."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr(
            "Dockerfile",
            f"FROM {_BASE_IMAGE}\n"
            'CMD ["/bin/sh", "-c", "while :; do sleep 60; done"]\n',
        )
    return out.getvalue()


def _drop_bucket(s3, bucket: str) -> None:
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        for obj in listed:
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_role(iam, role: str) -> None:
    for undo in (
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_ROLE_POLICY),
        lambda: iam.delete_role(RoleName=role),
    ):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _image_state(mvm, arn: str) -> str | None:
    try:
        return mvm.get_microvm_image(imageIdentifier=arn)["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_image(ctx, mvm, arn: str) -> None:
    """Delete once the build has settled, then wait until the image reads as gone."""
    budget = min(_IMAGE_GONE_BUDGET_S * 2, ctx.time_left() or _IMAGE_GONE_BUDGET_S * 2)
    deadline = time.monotonic() + budget
    state, pause = _image_state(mvm, arn), 1.0
    while state in ("CREATING", "UPDATING") and time.monotonic() < deadline:
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
        state = _image_state(mvm, arn)
    if state is None:
        return
    try:
        mvm.delete_microvm_image(imageIdentifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    pause = 1.0
    while _image_state(mvm, arn) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"image {arn} still readable {budget:.0f}s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _managed_base(mvm) -> str:
    found, token = [], None
    while True:
        page = mvm.list_managed_microvm_images(**({"nextToken": token} if token else {}))
        found += [item["imageArn"] for item in page["items"]]
        token = page.get("nextToken")
        if not token or not page["items"]:
            break
    assert found, "ListManagedMicrovmImages offered no managed base image"
    return sorted(found)[0]


def _create_image(mvm, **kwargs) -> dict:
    """CreateMicrovmImage, retried while a new build role is not yet assumable."""
    delay = 1.0
    for attempt in range(8):
        try:
            return mvm.create_microvm_image(**kwargs)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "ResourceNotFoundException") or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _tags_once_settled(mvm, arn: str, expected: dict, budget: float) -> dict:
    """ListTags, re-read until it shows ``expected`` or the budget ends; returns the last read."""
    deadline = time.monotonic() + budget
    seen, pause = mvm.list_tags(Resource=arn)["Tags"], 1.0
    while seen != expected and time.monotonic() < deadline:
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
        seen = mvm.list_tags(Resource=arn)["Tags"]
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource refuses a 129-character tag key and leaves the tags as they were, while a
    128-character key, the documented maximum, removes exactly that tag.
    """
    mvm = ctx.client("lambda-microvms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-mvmuntag-")[:60].lower()

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=name, Key="context.zip", Body=_code_zip())

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
        }],
    }
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=name: _drop_role(iam, r))
    iam.put_role_policy(
        RoleName=name, PolicyName=_ROLE_POLICY,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow", "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{name}/*",
            }],
        }),
    )

    iam.get_waiter("role_exists").wait(RoleName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 15})
    created = _create_image(
        mvm, name=name, baseImageArn=_managed_base(mvm), buildRoleArn=role_arn,
        codeArtifact={"uri": f"s3://{name}/context.zip"}, logging={"disabled": {}},
        tags={"sim2real": CHECK},
    )
    image_arn = created["imageArn"]
    ctx.on_cleanup(lambda a=image_arn: _drop_image(ctx, mvm, a))

    budget = min(_IMAGE_BUILD_BUDGET_S, ctx.time_left() or _IMAGE_BUILD_BUDGET_S)
    deadline = time.monotonic() + budget
    state, pause = _image_state(mvm, image_arn), 1.0
    while state == "CREATING" and time.monotonic() < deadline:
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
        state = _image_state(mvm, image_arn)
    assert state == "CREATED", f"the image build ended in {state!r}, expected 'CREATED'"

    mvm.tag_resource(Resource=image_arn, Tags={_KEY_AT_LIMIT: "limit"})
    tagged = {"sim2real": CHECK, _KEY_AT_LIMIT: "limit"}
    seen = _tags_once_settled(mvm, image_arn, tagged, 60)
    assert seen == tagged, f"after tagging a 128-character key ListTags returned {seen!r}"

    got = _refused(lambda: mvm.untag_resource(Resource=image_arn, TagKeys=[_KEY_OVER_LIMIT]))
    assert got == ("InvalidParameterValueException", (
        f"1 validation error detected: Value '[{_KEY_OVER_LIMIT}]' at 'tagKeys' failed to satisfy "
        f"constraint: Member must satisfy constraint: [Member must have length less than or equal "
        f"to 128, Member must have length greater than or equal to 1, Member must satisfy regular "
        f"expression pattern: {_KEY_PATTERN}]"
    )), f"UntagResource with a 129-character key answered {got!r}"

    kept = mvm.list_tags(Resource=image_arn)["Tags"]
    assert kept == tagged, f"after the refused UntagResource ListTags returned {kept!r}"

    mvm.untag_resource(Resource=image_arn, TagKeys=[_KEY_AT_LIMIT])
    remaining = {"sim2real": CHECK}
    left = _tags_once_settled(mvm, image_arn, remaining, 60)
    assert left == remaining, (
        f"after UntagResource with the 128-character key ListTags returned {left!r}, "
        f"expected only {remaining!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
