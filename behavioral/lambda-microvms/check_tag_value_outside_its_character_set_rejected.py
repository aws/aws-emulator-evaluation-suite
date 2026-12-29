"""tag-value-outside-its-character-set-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-value-outside-its-character-set-rejected"
GROUP = "tagging"
SERVICES = ["lambda-microvms"]

_BASE_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_ROLE_POLICY = "read-own-code-artifact"
_IMAGE_BUILD_BUDGET_S = 600.0
_IMAGE_GONE_BUDGET_S = 240.0
_TAG_KEY = "sim2real-grammar"
_BAD_VALUE = "sim2real!value"
_GOOD_VALUE = "sim2real@value"
_TAG_PATTERN = "([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*)"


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
    """TagResource refuses a tag value holding '!', outside the tag character set, and stores
    nothing; the same value with '@', inside the set, is stored and read back by ListTags.
    """
    mvm = ctx.client("lambda-microvms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-mvmtagval-")[:60].lower()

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

    baseline = {"sim2real": CHECK}
    before = _tags_once_settled(mvm, image_arn, baseline, 60)
    assert before == baseline, f"ListTags on the new image returned {before!r}, expected {baseline!r}"

    got = _refused(lambda: mvm.tag_resource(Resource=image_arn, Tags={_TAG_KEY: _BAD_VALUE}))
    assert got == ("InvalidParameterValueException", (
        f"1 validation error detected: Value '{{{_TAG_KEY}={_BAD_VALUE}}}' at 'tags' failed to "
        f"satisfy constraint: Map value must satisfy constraint: [Member must have length less "
        f"than or equal to 256, Member must have length greater than or equal to 0, Member must "
        f"satisfy regular expression pattern: {_TAG_PATTERN}]"
    )), f"TagResource with value {_BAD_VALUE!r} answered {got!r}"

    after_refusal = mvm.list_tags(Resource=image_arn)["Tags"]
    assert after_refusal == baseline, (
        f"after the refused TagResource ListTags returned {after_refusal!r}, expected {baseline!r}"
    )

    mvm.tag_resource(Resource=image_arn, Tags={_TAG_KEY: _GOOD_VALUE})
    wanted = {"sim2real": CHECK, _TAG_KEY: _GOOD_VALUE}
    stored = _tags_once_settled(mvm, image_arn, wanted, 60)
    assert stored == wanted, f"after TagResource with {_GOOD_VALUE!r} ListTags returned {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
