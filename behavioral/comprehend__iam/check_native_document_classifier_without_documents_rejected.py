"""native-document-classifier-without-documents-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "native-document-classifier-without-documents-rejected"
GROUP = "access-role"
SERVICES = ["comprehend", "iam"]

_POLICY = "classifier-io"
_GONE_BUDGET_S = 600.0
_MISSING = ("CLASSIFIER_INVALID_INPUT: You need to provide documents S3 Uri when using "
            "semi-structured document type.")


def _teardown(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _left(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - 60.0))


def _drain_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, name):
    try:
        iam.delete_role_policy(RoleName=name, PolicyName=_POLICY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=name)


def _refusal(call):
    """(code, message) of the refused call; a call AWS accepts fails the check."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted: {accepted!r}")


def _retire(ctx, nlp, arn):
    """Stop and delete a classifier an over-permissive answer created, then wait until gone."""
    deadline = time.monotonic() + _left(ctx, _GONE_BUDGET_S)
    while True:
        try:
            state = nlp.describe_document_classifier(
                DocumentClassifierArn=arn)["DocumentClassifierProperties"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state in ("SUBMITTED", "TRAINING"):
            nlp.stop_training_document_classifier(DocumentClassifierArn=arn)
        elif state in ("TRAINED", "TRAINED_WITH_WARNING", "IN_ERROR", "STOPPED"):
            nlp.delete_document_classifier(DocumentClassifierArn=arn)
        if time.monotonic() > deadline:
            raise AssertionError(f"classifier still reads {state!r} at the end of its cleanup")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A native (SEMI_STRUCTURED_DOCUMENT) classifier request with no Documents location is refused
    with InvalidRequestException naming the missing documents URI.

    Reference: https://docs.aws.amazon.com/comprehend/latest/APIReference/API_DocumentClassifierInputDataConfig.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    nlp = ctx.client("comprehend")

    bucket = ctx.unique_name("sim2real-xsvc-ncl-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drain_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="labels/annotations.csv", Body=b"INVOICE,scan-001.pdf\n")

    role_name = ctx.unique_name("sim2real-xsvc-ncl-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "comprehend.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: _drop_role(iam, n), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:PutObject",
         "Resource": f"arn:aws:s3:::{bucket}/results/*"},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY, PolicyDocument=json.dumps(grants))
    # fixed-wait: IAM propagation; no API reports when a new role's policy is usable by Comprehend.
    time.sleep(20)

    name = ctx.unique_name("sim2real-xsvc-ncl-").replace("_", "-")
    arn = f"arn:aws:comprehend:{ctx.region}:{ctx.account}:document-classifier/{name}"
    # Registered first: a target that wrongly accepts the request has its classifier removed.
    ctx.on_cleanup(lambda a=arn: _retire(ctx, nlp, a))

    got = _refusal(lambda: nlp.create_document_classifier(
        DocumentClassifierName=name,
        DataAccessRoleArn=role["Arn"],
        LanguageCode="en",
        Mode="MULTI_CLASS",
        InputDataConfig={
            "DataFormat": "COMPREHEND_CSV",
            "S3Uri": f"s3://{bucket}/labels/annotations.csv",
            "DocumentType": "SEMI_STRUCTURED_DOCUMENT",
        },
        OutputDataConfig={"S3Uri": f"s3://{bucket}/results/"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    assert got == ("InvalidRequestException", _MISSING), f"the request without Documents got {got!r}"



if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
