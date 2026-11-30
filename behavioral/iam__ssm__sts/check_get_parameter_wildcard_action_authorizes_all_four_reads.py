"""get-parameter-wildcard-action-authorizes-all-four-reads."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-parameter-wildcard-action-authorizes-all-four-reads"
GROUP = "iam-authorization"
SERVICES = ["iam", "ssm", "sts"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead.

    A new role session's token can briefly be unrecognized by SSM; that answer is retried.
    """
    for attempt in range(10):
        try:
            out = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "UnrecognizedClientException" and attempt < 9:
                time.sleep(min(2 ** attempt, 8))
                continue
            return code, exc.response["Error"]["Message"]
        raise AssertionError(f"the call was expected to be refused but returned {out!r}")
    raise AssertionError("unreachable")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _retry_denied(fn, code: str):
    """``fn()``, retrying ``code`` with backoff while a new role or policy propagates."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            settling = {code, "UnrecognizedClientException"}
            if exc.response["Error"]["Code"] not in settling or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """One Allow of ssm:GetParameter* serves GetParameter, GetParameters, GetParameterHistory and
    GetParametersByPath on the granted names, while an action outside that prefix stays refused.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/ps-retrieval-authorization.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    ssm = ctx.client("ssm")

    folder = "/" + ctx.unique_name("sim2real-xsvc-gpstar")
    leaf = f"{folder}/setting"
    ssm.put_parameter(Name=leaf, Value="first", Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=leaf), "ParameterNotFound"))
    ssm.put_parameter(Name=leaf, Value="second", Type="String", Overwrite=True)

    prefix = f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter"
    role = ctx.unique_name("sim2real-xsvc-gpstar-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="reads", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "ssm:GetParameter*",
            "Resource": [f"{prefix}{folder}", f"{prefix}{leaf}"],
        }],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="reads"), "NoSuchEntity"))

    session = ctx.unique_name("sim2real-xsvc-s-")
    c = _retry_denied(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session),
                      "AccessDenied")["Credentials"]
    reader = ctx.client("ssm", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })

    one = _retry_denied(lambda: reader.get_parameter(Name=leaf), "AccessDeniedException")
    assert (one["Parameter"]["Value"], one["Parameter"]["Version"]) == ("second", 2), (
        f"GetParameter returned {one['Parameter']!r}, expected value 'second' at version 2")

    many = _retry_denied(lambda: reader.get_parameters(Names=[leaf]), "AccessDeniedException")
    assert [p["Value"] for p in many["Parameters"]] == ["second"], (
        f"GetParameters returned {many['Parameters']!r}")
    assert many["InvalidParameters"] == [], f"GetParameters flagged {many['InvalidParameters']!r}"

    history = _retry_denied(lambda: [
        h["Value"] for page in reader.get_paginator("get_parameter_history").paginate(Name=leaf)
        for h in page["Parameters"]], "AccessDeniedException")
    assert sorted(history) == ["first", "second"], (
        f"GetParameterHistory returned values {history!r}, expected both versions")

    by_path = _retry_denied(lambda: [
        p["Name"] for page in reader.get_paginator("get_parameters_by_path").paginate(Path=folder)
        for p in page["Parameters"]], "AccessDeniedException")
    assert by_path == [leaf], f"GetParametersByPath on the folder returned {by_path!r}"

    # PutParameter does not begin with GetParameter, so the wildcard does not reach it.
    code, message = _refusal(
        lambda: reader.put_parameter(Name=leaf, Value="third", Type="String", Overwrite=True))
    assert (code, message) == (
        "AccessDeniedException",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/{session} is not authorized to "
        f"perform: ssm:PutParameter on resource: {prefix}{leaf} because no identity-based "
        "policy allows the ssm:PutParameter action",
    ), f"PutParameter under a GetParameter* grant answered {code!r}: {message!r}"
    after = ssm.get_parameter(Name=leaf)["Parameter"]
    assert (after["Value"], after["Version"]) == ("second", 2), (
        f"the refused PutParameter changed the parameter to {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
