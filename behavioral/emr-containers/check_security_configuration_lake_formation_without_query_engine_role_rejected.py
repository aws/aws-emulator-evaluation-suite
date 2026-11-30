"""security-configuration-lake-formation-without-query-engine-role-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-configuration-lake-formation-without-query-engine-role-rejected"
GROUP = "validation"
SERVICES = ["emr-containers"]

SESSION_TAG = "sim2real-fgac-session"
SECURE_NAMESPACE = "sim2real-secure"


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


def _refusal(ctx, emrc, **request) -> tuple[str, str]:
    """The (code, message) CreateSecurityConfiguration is refused with.

    An acceptance registers the delete of what it made, then raises quoting the answer.
    """
    try:
        answer = emrc.create_security_configuration(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(
        _teardown(
            lambda sid=answer["id"]: emrc.delete_security_configuration(id=sid),
            "ResourceNotFoundException",
        )
    )
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _lake_formation(role_arn: str | None, cluster: str) -> dict:
    config = {
        "authorizedSessionTagValue": SESSION_TAG,
        "secureNamespaceInfo": {"clusterId": cluster, "namespace": SECURE_NAMESPACE},
    }
    if role_arn is not None:
        config["queryEngineRoleArn"] = role_arn
    return {"authorizationConfiguration": {"lakeFormationConfiguration": config}}


def _names_listed(emrc) -> set[str]:
    names: set[str] = set()
    token = None
    while True:
        page = emrc.list_security_configurations(**({"nextToken": token} if token else {}))
        names.update(sc["name"] for sc in page["securityConfigurations"])
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Lake Formation security configuration that names no query engine role is refused and
    never listed, while the same configuration naming one is created and listed.
    """
    emrc = ctx.client("emr-containers")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-emrc-qe-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": ["sts:AssumeRole", "sts:TagSession"],
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    cluster = ctx.unique_name("sim2real-fgac-eks-")
    accepted_name = ctx.unique_name("sim2real-sc-qe-")
    created = emrc.create_security_configuration(
        clientToken=ctx.unique_name("tok-"),
        name=accepted_name,
        securityConfigurationData=_lake_formation(role_arn, cluster),
        tags={"sim2real": CHECK},
    )
    config_id = created["id"]
    ctx.on_cleanup(
        _teardown(
            lambda: emrc.delete_security_configuration(id=config_id),
            "ResourceNotFoundException",
        )
    )
    stored = emrc.describe_security_configuration(id=config_id)["securityConfiguration"]
    lf = stored["securityConfigurationData"]["authorizationConfiguration"][
        "lakeFormationConfiguration"
    ]
    assert lf["queryEngineRoleArn"] == role_arn, (
        f"the accepted configuration stored queryEngineRoleArn {lf.get('queryEngineRoleArn')!r}"
    )

    refused_name = ctx.unique_name("sim2real-sc-noqe-")
    got = _refusal(
        ctx,
        emrc,
        clientToken=ctx.unique_name("tok-"),
        name=refused_name,
        securityConfigurationData=_lake_formation(None, cluster),
        tags={"sim2real": CHECK},
    )
    member = "securityConfigurationData.authorizationConfiguration.lakeFormationConfiguration"
    expected = (
        "ValidationException",
        f"Request is missing required parameter: '{member}.queryEngineRoleArn'",
    )
    assert got == expected, (
        f"a configuration without a query engine role gave {got!r}, expected {expected!r}"
    )

    listed = _names_listed(emrc)
    deadline = time.monotonic() + min(120.0, max(ctx.time_left() - 30.0, 5.0))
    pause = 1.0
    while accepted_name not in listed and time.monotonic() < deadline:
        time.sleep(pause)
        pause = min(pause * 2, 2.0)
        listed = _names_listed(emrc)
    assert accepted_name in listed, (
        f"the accepted configuration {accepted_name!r} never appeared in "
        f"ListSecurityConfigurations ({len(listed)} names listed)"
    )

    after = _names_listed(emrc)
    assert refused_name not in after, (
        f"the refused configuration {refused_name!r} is listed by ListSecurityConfigurations"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
