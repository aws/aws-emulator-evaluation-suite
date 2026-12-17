"""create-crawler-with-lake-formation-credentials-rejected-without-data-location-permission."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-crawler-with-lake-formation-credentials-rejected-without-data-location-permission"
GROUP = "lf-crawler-credentials"
SERVICES = ["glue", "lakeformation"]

_GLUE_ROLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
#: The refusal opens with the unpermitted S3 location and closes with a pointer to the guide.
_REFUSAL_HEAD = "Insufficient Lake Formation permission(s) on s3://{bucket}/tickets/."
_REFUSAL_TAIL = " in the AWS Glue User Guide."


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


def _retrying(fn, codes: tuple[str, ...], what: str):
    """``fn()`` retried on ``codes`` while a just-created role propagates to the service."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise AssertionError(f"{what} kept failing: {exc.response['Error']!r}") from exc
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of a call that must be refused; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _empty_and_drop(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _service_role(ctx, iam, service: str) -> tuple[str, str]:
    """(name, arn) of a role ``service`` may assume; its cleanup is registered at once."""
    name = ctx.unique_name("sim2real-xsvc-lfcrd-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _inline(ctx, iam, role: str, policy_name: str, statements: list) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy_name), "NoSuchEntity"))


@tags("axis:rejection", "cap:c2", "concern:negative-classes",
      "depends:aws-managed-policy:AWSGlueServiceRole", "plane:control")
def run(ctx) -> None:
    """CreateCrawler and UpdateCrawler refuse UseLakeFormationCredentials when the crawler role has
    no Lake Formation permission on the registered S3 location, while the identical crawler that
    uses its IAM role is accepted.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/crawler-lf-integ.html
    """
    glue, lf = ctx.client("glue"), ctx.client("lakeformation")
    s3, iam = ctx.client("s3"), ctx.client("iam")

    bucket = ctx.unique_name("sim2real-xsvc-lfcrd-")
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    stem = ctx.unique_name("sim2real_lfcrd_").replace("-", "_").lower()
    database = f"{stem}_db"
    glue.create_database(DatabaseInput={"Name": database, "CreateTableDefaultPermissions": []},
                         Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))

    reg_name, reg_arn = _service_role(ctx, iam, "lakeformation.amazonaws.com")
    _inline(ctx, iam, reg_name, "location", [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}])
    location = f"arn:aws:s3:::{bucket}/tickets"
    _retrying(lambda: lf.register_resource(ResourceArn=location, RoleArn=reg_arn,
                                           UseServiceLinkedRole=False),
              ("InvalidInputException", "AccessDeniedException"), "RegisterResource")
    ctx.on_cleanup(_teardown(lambda: lf.deregister_resource(ResourceArn=location),
                             "EntityNotFoundException"))

    crawl_name, crawl_arn = _service_role(ctx, iam, "glue.amazonaws.com")
    iam.attach_role_policy(RoleName=crawl_name, PolicyArn=_GLUE_ROLE_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(
        RoleName=crawl_name, PolicyArn=_GLUE_ROLE_POLICY), "NoSuchEntity"))
    _inline(ctx, iam, crawl_name, "crawl", [
        {"Effect": "Allow", "Action": "lakeformation:GetDataAccess", "Resource": "*"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}])

    def spec(name: str, use_lf: bool) -> dict:
        return {"Name": name, "Role": crawl_arn, "DatabaseName": database,
                "Targets": {"S3Targets": [{"Path": f"s3://{bucket}/tickets/"}]},
                "LakeFormationConfiguration": {"UseLakeFormationCredentials": use_lf,
                                               "AccountId": ctx.account}}

    # Control: the same crawler on its IAM role is accepted once the role is assumable.
    control = ctx.unique_name("sim2real-xsvc-lfcrd-")
    _retrying(lambda: glue.create_crawler(**spec(control, False), Tags={"sim2real": CHECK}),
              ("InvalidInputException",), "CreateCrawler on the IAM role")
    ctx.on_cleanup(_teardown(lambda: glue.delete_crawler(Name=control),
                             "EntityNotFoundException"))
    kept = glue.get_crawler(Name=control)["Crawler"]["LakeFormationConfiguration"]
    assert kept == {"UseLakeFormationCredentials": False, "AccountId": ctx.account}, (
        f"the control crawler's LakeFormationConfiguration reads back as {kept!r}")

    head = _REFUSAL_HEAD.format(bucket=bucket)
    refused = ctx.unique_name("sim2real-xsvc-lfcrd-")
    code, message = _refusal(lambda: glue.create_crawler(**spec(refused, True),
                                                         Tags={"sim2real": CHECK}))
    ctx.on_cleanup(_teardown(lambda: glue.delete_crawler(Name=refused),
                             "EntityNotFoundException"))
    assert (code == "InvalidInputException" and message.startswith(head)
            and message.endswith(_REFUSAL_TAIL)), (
        f"CreateCrawler with Lake Formation credentials answered {code!r}: {message!r}")
    absent, _ = _refusal(lambda: glue.get_crawler(Name=refused))
    assert absent == "EntityNotFoundException", f"the refused crawler exists anyway ({absent!r})"

    code, message = _refusal(lambda: glue.update_crawler(**spec(control, True)))
    assert (code == "InvalidInputException" and message.startswith(head)
            and message.endswith(_REFUSAL_TAIL)), (
        f"UpdateCrawler to Lake Formation credentials answered {code!r}: {message!r}")
    after = glue.get_crawler(Name=control)["Crawler"]["LakeFormationConfiguration"]
    assert after == kept, f"the refused update still changed the crawler to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
