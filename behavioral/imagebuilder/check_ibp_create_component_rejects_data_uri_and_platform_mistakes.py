"""ibp-create-component-rejects-data-uri-and-platform-mistakes."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-create-component-rejects-data-uri-and-platform-mistakes"
GROUP = "component-validation"
SERVICES = ['imagebuilder']

_MISSING_URI_MESSAGE = "The value supplied for parameter 'uri' is not valid. Not Found"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateComponent's `uri` alternative to `data` fetches the document from S3 at create time:
    a uri naming an object that is not yet there is rejected and mints no build version, and the
    identical call succeeds once the object is put in place, with the fetched bytes stored verbatim.
    """
    ib = ctx.client("imagebuilder")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx)
    key = "component.yaml"
    name = ctx.unique_name("sim2real-ibp-")
    uri = f"s3://{bucket}/{key}"

    code, message = _error(lambda: ib.create_component(
        name=name, semanticVersion="1.0.0", platform="Linux", uri=uri), _undo_component(ctx))
    assert code == "InvalidParameterValueException", f"uri to a missing object raised {code!r}"
    assert message == _MISSING_URI_MESSAGE, f"uri to a missing object raised message {message!r}"

    listed = ib.list_components(
        owner="Self", filters=[{"name": "name", "values": [name]}])["componentVersionList"]
    assert listed == [], f"expected no component versions under {name!r}, found {listed!r}"

    s3.put_object(Bucket=bucket, Key=key, Body=_DOC.encode("utf-8"))
    arn = ib.create_component(
        name=name, semanticVersion="1.0.0", platform="Linux", uri=uri,
        tags={"sim2real": CHECK})["componentBuildVersionArn"]
    ctx.on_cleanup(lambda: _delete_component(ib, arn))
    assert arn.endswith("/1.0.0/1"), f"restored uri create returned {arn!r}"

    got = ib.get_component(componentBuildVersionArn=arn)["component"]
    assert got["arn"] == arn, f"get_component returned arn {got.get('arn')!r}, expected {arn!r}"
    assert got["platform"] == "Linux", f"get_component returned platform {got.get('platform')!r}"
    assert got["data"] == _DOC, f"uri-sourced component stored {got.get('data')!r}"

# ----- helpers -----
#: A minimal valid component document, shaped like the task's install-awscli-v2 component.
_DOC = (
    "name: install-awscli-v2\n"
    "description: Installs AWS CLI version 2 on Amazon Linux 2\n"
    "schemaVersion: 1.0\n"
    "phases:\n"
    "  - name: build\n"
    "    steps:\n"
    "      - name: InstallAWSCLIv2\n"
    "        action: ExecuteBash\n"
    "        inputs:\n"
    "          commands:\n"
    "            - echo install\n"
    "  - name: validate\n"
    "    steps:\n"
    "      - name: ValidateAWSCLIv2\n"
    "        action: ExecuteBash\n"
    "        inputs:\n"
    "          commands:\n"
    "            - echo validate\n"
)


def _error(fn, undo=None) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. Raises when the call SUCCEEDS — after handing the
    response to `undo`, so an accepted create real AWS rejects does not leak."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    if undo is not None:
        undo(resp)
    raise AssertionError(f"the call succeeded; real AWS rejects it. Response: {resp!r}")


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-ibp-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        # us-east-1 is the one region CreateBucket rejects a LocationConstraint for; a
        # transport detail of the S3 API, not an environment assumption.
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _empty_and_delete_bucket(ctx, name) -> None:
    s3 = ctx.client("s3")
    objects = s3.list_objects_v2(Bucket=name).get("Contents", [])
    if objects:
        s3.delete_objects(Bucket=name, Delete={"Objects": [{"Key": o["Key"]} for o in objects]})
    s3.delete_bucket(Bucket=name)


def _delete_component(ib, arn) -> None:
    try:
        ib.delete_component(componentBuildVersionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _undo_component(ctx):
    ib = ctx.client("imagebuilder")
    return lambda r: ctx.on_cleanup(lambda: _delete_component(ib, r["componentBuildVersionArn"]))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
