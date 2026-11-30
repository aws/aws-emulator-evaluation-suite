"""stop-completed-thing-registration-task-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-completed-thing-registration-task-rejected"
GROUP = "bulk-registration"
SERVICES = ["iot"]

_TEMPLATE = {
    "Parameters": {"ThingName": {"Type": "String"}, "Batch": {"Type": "String"}},
    "Resources": {
        "thing": {
            "Type": "AWS::IoT::Thing",
            "Properties": {
                "ThingName": {"Ref": "ThingName"},
                "AttributePayload": {"batch": {"Ref": "Batch"}},
            },
        }
    },
}
_TERMINAL = ("Completed", "Failed", "Cancelled")
_AWSIOTTHINGSREGISTRATION_INLINE = "AWSIoTThingsRegistration"


def _awsiotthingsregistration_inline_document(ctx) -> str:
    """The statements of the AWS-managed AWSIoTThingsRegistration policy, as an inline policy."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "iot:AddThingToThingGroup",
                    "iot:AttachPolicy",
                    "iot:AttachPrincipalPolicy",
                    "iot:AttachThingPrincipal",
                    "iot:CreateCertificateFromCsr",
                    "iot:CreatePolicy",
                    "iot:CreateThing",
                    "iot:DescribeCertificate",
                    "iot:DescribeThing",
                    "iot:DescribeThingGroup",
                    "iot:DescribeThingType",
                    "iot:DetachPolicy",
                    "iot:DetachThingPrincipal",
                    "iot:GetPolicy",
                    "iot:ListAttachedPolicies",
                    "iot:ListPolicyPrincipals",
                    "iot:ListPrincipalPolicies",
                    "iot:ListPrincipalThings",
                    "iot:ListTargetsForPolicy",
                    "iot:ListThingGroupsForThing",
                    "iot:ListThingPrincipals",
                    "iot:RegisterCertificate",
                    "iot:RegisterThing",
                    "iot:RemoveThingFromThingGroup",
                    "iot:UpdateCertificate",
                    "iot:UpdateThing",
                    "iot:UpdateThingGroupsForThing",
                    "iot:AddThingToBillingGroup",
                    "iot:DescribeBillingGroup",
                    "iot:RemoveThingFromBillingGroup"
                ],
                "Resource": [
                    "*"
                ]
            }
        ]
    })


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled_task(iot, task_id: str, budget_s: float = 240.0) -> dict:
    """DescribeThingRegistrationTask once the task reports a terminal status."""
    deadline = time.monotonic() + budget_s
    while True:
        got = iot.describe_thing_registration_task(taskId=task_id)
        if got["status"] in _TERMINAL:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"registration task still {got['status']!r} after {budget_s}s")
        time.sleep(2)


def _empty_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    """Remove the role's inline and managed policies, then the role."""
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    for pol in iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]:
        iam.detach_role_policy(RoleName=role, PolicyArn=pol["PolicyArn"])
    iam.delete_role(RoleName=role)


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c4",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A bulk registration task renders its template once per input line into real things, and
    once it has completed, StopThingRegistrationTask refuses it and the task stays Completed.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/bulk-provisioning.html
    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_StopThingRegistrationTask.html
    """
    iot = ctx.client("iot")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-iot-bulk-")
    # us-east-1 refuses an explicit LocationConstraint; every other Region requires one.
    placement = (
        {} if ctx.region == "us-east-1"
        else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    )
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    batch = ctx.unique_name("batch-")
    names = [ctx.unique_name("sim2real-behav-iot-bulk-a-"), ctx.unique_name("sim2real-behav-iot-bulk-b-")]
    body = "\n".join(json.dumps({"ThingName": n, "Batch": batch}) for n in names) + "\n"
    s3.put_object(Bucket=bucket, Key="things.json", Body=body.encode())

    role = ctx.unique_name("sim2real-behav-iot-bulk-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_AWSIOTTHINGSREGISTRATION_INLINE,
                        PolicyDocument=_awsiotthingsregistration_inline_document(ctx))
    read_input = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": f"arn:aws:s3:::{bucket}/*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-input", PolicyDocument=json.dumps(read_input))

    for name in names:
        ctx.on_cleanup(
            _teardown(lambda n=name: iot.delete_thing(thingName=n), "ResourceNotFoundException")
        )

    # fixed-wait: IAM exposes no condition that says the new role is assumable by IoT yet.
    time.sleep(12)
    task_id = iot.start_thing_registration_task(
        templateBody=json.dumps(_TEMPLATE), inputFileBucket=bucket,
        inputFileKey="things.json", roleArn=role_arn,
    )["taskId"]
    # Runs before the role and bucket teardowns: the task must be finished before they go.
    ctx.on_cleanup(lambda: _settled_task(iot, task_id))

    done = _settled_task(iot, task_id)
    assert (done["status"], done.get("successCount"), done.get("failureCount")) == (
        "Completed", 2, 0
    ), f"task settled as {done['status']!r} with {done.get('successCount')!r} registered and " \
       f"{done.get('failureCount')!r} failed: {done.get('message')!r}"

    for name in names:
        thing = iot.describe_thing(thingName=name)
        assert thing.get("attributes") == {"batch": batch}, (
            f"thing {name!r} carries attributes {thing.get('attributes')!r}, expected the batch value"
        )

    code, message = _refusal(lambda: iot.stop_thing_registration_task(taskId=task_id))
    assert (code, message) == ("InvalidRequestException", "Not Able to cancel"), (
        f"stopping the completed task gave {code!r}: {message!r}"
    )

    after = iot.describe_thing_registration_task(taskId=task_id)
    assert after["status"] == "Completed", (
        f"after the refused stop the task reports {after['status']!r}, expected 'Completed'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
