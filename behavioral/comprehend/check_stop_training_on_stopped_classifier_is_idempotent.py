"""stop-training-on-stopped-classifier-is-idempotent."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-training-on-stopped-classifier-is-idempotent"
GROUP = "model-training"
SERVICES = ["comprehend"]

_BUDGET_S = 1500
_TERMINAL = {"TRAINED", "TRAINED_WITH_WARNING", "STOPPED", "IN_ERROR"}
_GONE = "RESOURCE_NOT_FOUND: Could not find specified resource."

_LABELLED = {
    "BILLING": [
        "My card was charged twice for the same monthly plan",
        "Please refund the duplicate payment on my last statement",
        "The invoice total does not match the price I agreed to",
        "Why was a late fee added when I paid before the due date",
        "I need a copy of the receipt for the annual renewal",
        "The discount code was not applied to my order total",
        "Can you change the billing address on my account",
        "I was billed after I cancelled the subscription",
        "The tax amount on this invoice looks incorrect",
        "Please update the credit card used for automatic payments",
        "My statement shows a charge I do not recognise",
        "How do I switch from monthly to yearly billing",
    ],
    "SHIPPING": [
        "My parcel has not moved from the depot for five days",
        "The courier left the package at the wrong address",
        "Can I change the delivery date for my order",
        "The tracking number you sent does not show any updates",
        "My box arrived crushed and two items were broken",
        "How long does express delivery take to the coast",
        "The order was marked delivered but nothing arrived",
        "Please send the replacement to my office instead",
        "Is weekend delivery available in my area",
        "The shipment was split and only half has arrived",
        "I need to add a buzzer code for the delivery driver",
        "Can the package be held at the local post office",
    ],
}


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was accepted but should have been refused: {answer!r}")


def _guarded(undo, *gone: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            left = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if left:
                raise AssertionError(f"{len(left)} object(s) could not be deleted: {left[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _status(comprehend, arn: str) -> dict:
    return comprehend.describe_document_classifier(DocumentClassifierArn=arn)[
        "DocumentClassifierProperties"
    ]


def _wait_status(ctx, comprehend, arn: str, wanted: set, budget_s: float) -> dict:
    """Poll the classifier until its status is in ``wanted``; raises when the budget runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 30) if left else budget_s)
    while True:
        props = _status(comprehend, arn)
        if props["Status"] in wanted:
            return props
        if time.monotonic() > deadline:
            raise AssertionError(
                f"classifier stayed {props['Status']!r}, never reached {sorted(wanted)!r}"
            )
        time.sleep(2)


def _wait_gone(ctx, comprehend, arn: str, budget_s: float) -> None:
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 5) if left else budget_s)
    while True:
        try:
            _status(comprehend, arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("classifier still readable after its delete")
        time.sleep(2)


def _retire(ctx, comprehend, arn: str) -> None:
    """Stop the classifier if it still trains, wait for a terminal status, delete it, wait gone."""
    try:
        props = _status(comprehend, arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if props["Status"] not in _TERMINAL | {"DELETING"}:
        if props["Status"] in {"SUBMITTED", "TRAINING"}:
            comprehend.stop_training_document_classifier(DocumentClassifierArn=arn)
        _wait_status(ctx, comprehend, arn, _TERMINAL, budget_s=840)
    if props["Status"] != "DELETING":
        comprehend.delete_document_classifier(DocumentClassifierArn=arn)
    _wait_gone(ctx, comprehend, arn, budget_s=600)


def _create_classifier(comprehend, name: str, bucket: str, role_arn: str) -> str:
    """CreateDocumentClassifier, retried while the new role is not yet visible to the service."""
    delay = 2.0
    for attempt in range(8):
        try:
            return comprehend.create_document_classifier(
                DocumentClassifierName=name,
                DataAccessRoleArn=role_arn,
                LanguageCode="en",
                InputDataConfig={"S3Uri": f"s3://{bucket}/training/labels.csv"},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["DocumentClassifierArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Stopping training is idempotent: a second StopTrainingDocumentClassifier on a STOPPED
    classifier succeeds with an empty answer and leaves it STOPPED; once the classifier is
    deleted the same call answers not-found."""
    comprehend = ctx.client("comprehend")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-stclf-").lower()
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_guarded(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    rows = [f"{label},{text}" for label, texts in _LABELLED.items() for text in texts]
    s3.put_object(
        Bucket=bucket, Key="training/labels.csv", Body=("\n".join(rows) + "\n").encode()
    )

    role = ctx.unique_name("sim2real-stclf-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "comprehend.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="training-data", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_guarded(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="training-data"), "NoSuchEntity"
    ))
    # IAM exposes no signal that a new role is assumable by the service; the create retries too.
    time.sleep(10)  # fixed-wait: IAM propagation of the new role

    name = ctx.unique_name("sim2real-stclf-")
    arn = _create_classifier(comprehend, name, bucket, role_arn)
    ctx.on_cleanup(lambda: _retire(ctx, comprehend, arn))

    props = _wait_status(ctx, comprehend, arn, {"TRAINING"} | _TERMINAL, budget_s=600)
    assert props["Status"] == "TRAINING", (
        f"classifier reached {props['Status']!r} before training: {props.get('Message')!r}"
    )

    comprehend.stop_training_document_classifier(DocumentClassifierArn=arn)
    props = _wait_status(ctx, comprehend, arn, _TERMINAL, budget_s=840)
    assert props["Status"] == "STOPPED", (
        f"a stopped training ended {props['Status']!r}, expected 'STOPPED': {props.get('Message')!r}"
    )

    again = comprehend.stop_training_document_classifier(DocumentClassifierArn=arn)
    again.pop("ResponseMetadata", None)
    assert again == {}, f"a repeated stop on a STOPPED classifier answered {again!r}, expected {{}}"
    after = _status(comprehend, arn)
    assert after["Status"] == "STOPPED", (
        f"a repeated stop moved the classifier to {after['Status']!r}, expected 'STOPPED'"
    )

    comprehend.delete_document_classifier(DocumentClassifierArn=arn)
    _wait_gone(ctx, comprehend, arn, budget_s=600)

    got = _refusal(lambda: comprehend.stop_training_document_classifier(DocumentClassifierArn=arn))
    assert got == ("ResourceNotFoundException", _GONE), (
        f"stopping a deleted classifier answered {got!r}, expected "
        f"{('ResourceNotFoundException', _GONE)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
