"""standard-parameter-at-four-kilobytes-serves-whole-and-one-byte-more-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "standard-parameter-at-four-kilobytes-serves-whole-and-one-byte-more-rejected"
GROUP = "size-limits"
SERVICES = ["appconfig", "appconfigdata", "ssm"]

_LABEL = {"sim2real": CHECK}
_STANDARD_LIMIT = 4096
_ID = re.compile(r"[a-z0-9]{7}")
_ENDED = {"COMPLETE", "ROLLED_BACK", "REVERTED"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _document(size: int) -> str:
    """A JSON object of exactly ``size`` ASCII bytes."""
    shell = json.dumps({"pad": ""})
    doc = json.dumps({"pad": "x" * (size - len(shell))})
    assert len(doc.encode()) == size, f"built a {len(doc.encode())}-byte document, not {size}"
    return doc


def _reader_role(iam, name: str, parameter_arn: str) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["ssm:GetParameter"], "Resource": parameter_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="read-parameter", PolicyDocument=json.dumps(policy))
    return arn


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _profile(ac, **request) -> str:
    """Create the profile, waiting out the new role's propagation with a bounded backoff."""
    pause = 1.0
    for attempt in range(10):
        try:
            return ac.create_configuration_profile(**request)["Id"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _until_ended(ac, app_id: str, env_id: str, number: int, left) -> dict:
    budget = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        got = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if got["State"] in _ENDED:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {got['State']!r} after {budget}s")
        time.sleep(2)


def _served(data, app_id: str, env_id: str, profile_id: str, left) -> bytes:
    """The configuration a fresh session is first served, polled until it is non-empty."""
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        token = data.start_configuration_session(
            ApplicationIdentifier=app_id, EnvironmentIdentifier=env_id,
            ConfigurationProfileIdentifier=profile_id)["InitialConfigurationToken"]
        body = data.get_latest_configuration(ConfigurationToken=token)["Configuration"].read()
        if body:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"no configuration was served within {budget}s")
        time.sleep(2)

@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Standard Parameter Store value holds at most 4 KB: one at exactly 4096 bytes deploys through
    AppConfig and is served whole, while a value one byte longer is refused with ValidationException.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    ac = ctx.client("appconfig")
    data = ctx.client("appconfigdata")

    name = ctx.unique_name("sim2real-xsvc-acps-")
    at_limit = _document(_STANDARD_LIMIT)
    put = ssm.put_parameter(Name=name, Value=at_limit, Type="String", Tier="Standard",
                            Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    assert put["Version"] == 1, f"the first write of the parameter reported version {put['Version']!r}"

    over = ctx.unique_name("sim2real-xsvc-acpo-")
    got = _refusal(lambda: ssm.put_parameter(
        Name=over, Value=_document(_STANDARD_LIMIT + 1), Type="String", Tier="Standard"))
    expected = (
        "ValidationException",
        f"Standard tier parameters support a maximum parameter value of {_STANDARD_LIMIT} "
        "characters. To create a larger parameter value, upgrade the parameter to use the "
        "advanced-parameter tier. For more information, see "
        "https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-advanced-parameters.html",
    )
    assert got == expected, f"a Standard value one byte over the limit gave {got!r}"
    missing = _refusal(lambda: ssm.get_parameter(Name=over))
    assert missing[0] == "ParameterNotFound", f"the refused parameter reads back as {missing!r}"

    parameter_arn = ssm.get_parameter(Name=name)["Parameter"]["ARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:ssm:{re.escape(ctx.region)}:{ctx.account}:parameter/{re.escape(name)}",
        parameter_arn), f"the parameter's ARN is shaped {parameter_arn!r}"
    role = ctx.unique_name("sim2real-xsvc-acpr-")
    role_arn = _reader_role(iam, role, parameter_arn)
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acpa-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(app_id), f"the application got an Id shaped {app_id!r}"
    profile_id = _profile(ac, ApplicationId=app_id, Name="sized", Type="AWS.Freeform",
                          LocationUri=f"ssm-parameter://{name}", RetrievalRoleArn=role_arn,
                          Tags=_LABEL)
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id,
                                                ConfigurationProfileId=profile_id,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _ID.fullmatch(profile_id), f"the profile got an Id shaped {profile_id!r}"
    env_id = ac.create_environment(ApplicationId=app_id, Name="live", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(ApplicationId=app_id, EnvironmentId=env_id,
                                      DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _ID.fullmatch(env_id), f"the environment got an Id shaped {env_id!r}"
    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acpst-"), DeploymentDurationInMinutes=0,
        GrowthFactor=100, FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(strategy), f"the deployment strategy got an Id shaped {strategy!r}"

    number = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy,
        ConfigurationProfileId=profile_id, ConfigurationVersion="1", Tags=_LABEL,
    )["DeploymentNumber"]
    assert number == 1, f"the first deployment in the environment is numbered {number!r}"
    done = _until_ended(ac, app_id, env_id, number, ctx.time_left())
    assert (done["State"], done["ConfigurationVersion"]) == ("COMPLETE", "1"), (
        f"deploying the 4096-byte parameter ended {(done['State'], done['ConfigurationVersion'])!r}"
    )
    body = _served(data, app_id, env_id, profile_id, ctx.time_left())
    assert (len(body), body == at_limit.encode()) == (_STANDARD_LIMIT, True), (
        f"the served configuration is {len(body)} bytes, equal to the parameter: "
        f"{body == at_limit.encode()!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
