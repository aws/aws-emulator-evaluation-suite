"""ibp-create-component-from-an-s3-uri-stores-the-fetched-document."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ibp-create-component-from-an-s3-uri-stores-the-fetched-document"
GROUP = "component-round-trip"
SERVICES = ['imagebuilder']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateComponent's `uri` alternative to `data` has the service fetch the document from S3
    itself: GetComponent returns the fetched bytes verbatim, platform Linux, build version 1.
    The fetch is a one-time snapshot: overwriting the S3 object afterward leaves it unchanged.
    """
    ib = ctx.client("imagebuilder")
    bucket = _bucket(ctx)
    key = "component.yaml"
    ctx.client("s3").put_object(Bucket=bucket, Key=key, Body=_DOC.encode("utf-8"))

    name = ctx.unique_name("sim2real-ibp-")
    arn = ib.create_component(
        name=name, semanticVersion="1.0.0", platform="Linux",
        uri=f"s3://{bucket}/{key}", tags={"sim2real": CHECK},
    )["componentBuildVersionArn"]
    ctx.on_cleanup(lambda: _delete_component(ib, arn))
    assert arn.endswith(f":component/{name}/1.0.0/1"), f"create returned {arn!r}"

    comp = ib.get_component(componentBuildVersionArn=arn)["component"]
    assert comp["data"] == _DOC, f"uri-sourced component stored {comp['data']!r}"
    assert comp["platform"] == "Linux", f"platform {comp['platform']!r}"

    ctx.client("s3").put_object(Bucket=bucket, Key=key, Body=b"mutated-after-create")
    comp = ib.get_component(componentBuildVersionArn=arn)["component"]
    assert comp["data"] == _DOC, (
        f"GetComponent tracked the S3 object instead of the snapshot fetched at creation: "
        f"{comp['data']!r}"
    )


#: A minimal valid component document, with a build and a validate phase.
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
