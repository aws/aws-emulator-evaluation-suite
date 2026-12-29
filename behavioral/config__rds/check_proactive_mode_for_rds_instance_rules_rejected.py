"""proactive-mode-for-rds-instance-rules-rejected."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "proactive-mode-for-rds-instance-rules-rejected"
GROUP = "cross-service"
SERVICES = ["config", "rds"]

_RULES = ("RDS_STORAGE_ENCRYPTED", "RDS_ENHANCED_MONITORING_ENABLED")
_MODES_REFUSED = (
    "InvalidParameterValueException",
    "The AWS Config rule you are enabling does not support the specified evaluation modes. "
    "Confirm the evaluation modes for the rule are valid and try again.",
)
_NO_PROACTIVE_RULE = "No Config rule is enabled in proactive mode for the given resource type."
_CONFIG_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_RECORDER_READS = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow",
                   "Action": ["rds:DescribeDBInstances", "rds:ListTagsForResource"],
                   "Resource": "*"}],
})


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted: {result!r}")


def _wait(read, done, what, cap_s):
    """Re-read until ``done``; backs off from 2 s and raises once ``cap_s`` is spent."""
    deadline = time.monotonic() + cap_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached after {cap_s:.0f}s: {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _instance_state(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _delete_instance(rds, ident, cap_s):
    try:
        rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True,
                               DeleteAutomatedBackups=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    _wait(lambda: _instance_state(rds, ident), lambda s: s is None,
          f"DB instance {ident} deleted", cap_s)


def _delete_subnet(ec2, subnet_id):
    # The instance's network interfaces can hold the subnet for a while after it is gone.
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 30.0))


def _set_aside_recorders(ctx, cfg):
    """Config allows one customer recorder per Region: one already here is removed to make room and
    put back as it was, recording again if it was, after the check's own recorder is deleted."""
    for prior in cfg.describe_configuration_recorders()["ConfigurationRecorders"]:
        if prior.get("servicePrincipal"):
            continue  # a service-linked recorder does not count against the one-recorder limit
        name = prior["name"]
        recording = cfg.describe_configuration_recorder_status(
            ConfigurationRecorderNames=[name])["ConfigurationRecordersStatus"][0].get("recording")
        body = {k: prior[k] for k in ("name", "roleARN", "recordingGroup", "recordingMode")
                if k in prior}

        def put_back(body=body, recording=recording):
            cfg.put_configuration_recorder(ConfigurationRecorder=body)
            if recording:
                cfg.start_configuration_recorder(ConfigurationRecorderName=body["name"])

        ctx.on_cleanup(put_back)
        if recording:
            cfg.stop_configuration_recorder(ConfigurationRecorderName=name)
        cfg.delete_configuration_recorder(ConfigurationRecorderName=name)


def _proactive_names(cfg):
    listed = cfg.get_paginator("describe_config_rules").paginate(
        Filters={"EvaluationMode": "PROACTIVE"})
    return {r["ConfigRuleName"] for page in listed for r in page["ConfigRules"]}


def _network(ctx, ec2, rds, label, tag):
    """A VPC of this check with two subnets in two zones, as a DB subnet group."""
    spec = lambda kind: [{"ResourceType": kind, "Tags": tag}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock="10.73.0.0/16",
                         TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned an id shaped {vpc!r}"
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"a DB subnet group needs two zones; the Region lists {zones!r}"
    subnets = []
    for index, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.73.{index}.0/24", AvailabilityZone=zone,
                                TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _delete_subnet(ec2, s))
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", sid), (
            f"CreateSubnet returned an id shaped {sid!r}")
        subnets.append(sid)
    rds.create_db_subnet_group(DBSubnetGroupName=label, SubnetIds=subnets, Tags=tag,
                               DBSubnetGroupDescription="sim2real proactive evaluation subject")
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=label),
                             "DBSubnetGroupNotFoundFault"))
    return label


def _recorder(ctx, cfg, iam, label, tag):
    """An unstarted recorder of this check; Config enables a rule only once one exists."""
    role = iam.create_role(RoleName=label, AssumeRolePolicyDocument=_CONFIG_TRUST,
                           Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=label), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(label)}", role), (
        f"CreateRole returned an ARN shaped {role!r}")
    iam.put_role_policy(RoleName=label, PolicyName="describe-db-instances",
                        PolicyDocument=_RECORDER_READS)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=label, PolicyName="describe-db-instances"),
        "NoSuchEntity"))
    recorder = {"name": label, "roleARN": role,
                "recordingGroup": {"allSupported": False,
                                   "resourceTypes": ["AWS::RDS::DBInstance"]}}
    _set_aside_recorders(ctx, cfg)
    for attempt in range(10):
        try:
            cfg.put_configuration_recorder(ConfigurationRecorder=recorder)
            break
        except ClientError as exc:
            # A new role is refused until it reaches Config.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=label),
        "NoSuchConfigurationRecorderException"))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:control",
      "plane:data", "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """The RDS storage-encryption and enhanced-monitoring managed rules are refused in PROACTIVE
    mode but enabled in DETECTIVE mode, so a live DB instance's configuration, as RDS describes it,
    passes the schema check yet its proactive evaluation fails for want of a proactive rule.
    """
    cfg = ctx.client("config")
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-xsvc-rdsproactive-").lower()
    tag = [{"Key": "sim2real", "Value": label}]
    left = ctx.time_left()
    left = 1700.0 if left is None else left

    subnet_group = _network(ctx, ec2, rds, label, tag)
    instance = label[:63]
    rds.create_db_instance(
        DBInstanceIdentifier=instance, Engine="mysql", DBInstanceClass="db.t4g.micro",
        AllocatedStorage=20, StorageType="gp2", MasterUsername="sim2real",
        MasterUserPassword=secrets.token_hex(16), DBSubnetGroupName=subnet_group,
        BackupRetentionPeriod=0, MultiAZ=False, PubliclyAccessible=False,
        StorageEncrypted=False, MonitoringInterval=0, DeletionProtection=False, Tags=tag)
    ctx.on_cleanup(lambda: _delete_instance(rds, instance, 900.0))

    _recorder(ctx, cfg, iam, label, tag)

    # Positive control: a managed rule that supports PROACTIVE mode is enabled in it and listed.
    control_name = f"{label}-proactive-ctl"
    ctx.on_cleanup(_teardown(lambda: cfg.delete_config_rule(ConfigRuleName=control_name),
                             "NoSuchConfigRuleException"))
    cfg.put_config_rule(ConfigRule={
        "ConfigRuleName": control_name,
        "Scope": {"ComplianceResourceTypes": ["AWS::EC2::Subnet"]},
        "Source": {"Owner": "AWS",
                   "SourceIdentifier": "SUBNET_AUTO_ASSIGN_PUBLIC_IP_DISABLED"},
        "EvaluationModes": [{"Mode": "PROACTIVE"}]}, Tags=tag)
    _wait(lambda: _proactive_names(cfg), lambda names: control_name in names,
          "the PROACTIVE subnet rule listed", 60.0)
    for index, identifier in enumerate(_RULES):
        source = {"Owner": "AWS", "SourceIdentifier": identifier}
        scope = {"ComplianceResourceTypes": ["AWS::RDS::DBInstance"]}
        refused_name = f"{label}-proactive-{index}"
        ctx.on_cleanup(_teardown(lambda n=refused_name: cfg.delete_config_rule(ConfigRuleName=n),
                                 "NoSuchConfigRuleException"))
        got = _refusal(lambda n=refused_name, s=source, sc=scope: cfg.put_config_rule(
            ConfigRule={"ConfigRuleName": n, "Scope": sc, "Source": s,
                        "EvaluationModes": [{"Mode": "PROACTIVE"}]}, Tags=tag))
        assert got == _MODES_REFUSED, f"{identifier} in PROACTIVE mode: expected " \
            f"{_MODES_REFUSED!r}, got {got!r}"
        names = _proactive_names(cfg)
        assert control_name in names, "the PROACTIVE control rule is no longer listed"
        assert refused_name not in names, f"the refused {identifier} rule is listed as proactive"

        # The legal neighbour: the same rule in DETECTIVE mode is enabled.
        enabled_name = f"{label}-detective-{index}"
        cfg.put_config_rule(ConfigRule={"ConfigRuleName": enabled_name, "Scope": scope,
                                        "Source": source,
                                        "EvaluationModes": [{"Mode": "DETECTIVE"}]}, Tags=tag)
        ctx.on_cleanup(_teardown(lambda n=enabled_name: cfg.delete_config_rule(ConfigRuleName=n),
                                 "NoSuchConfigRuleException"))
        rule = cfg.describe_config_rules(ConfigRuleNames=[enabled_name])["ConfigRules"][0]
        assert (rule["Source"], rule["EvaluationModes"]) == (
            source, [{"Mode": "DETECTIVE"}]), f"the DETECTIVE {identifier} rule reads {rule!r}"

    state = _wait(lambda: _instance_state(rds, instance),
                  lambda s: s is not None and s["DBInstanceStatus"] == "available",
                  f"DB instance {instance} available", max(60.0, left - 900.0))
    assert (state["Engine"], state["StorageEncrypted"], state["MonitoringInterval"]) == (
        "mysql", False, 0), (
        f"the instance reads engine {state['Engine']!r}, StorageEncrypted "
        f"{state['StorageEncrypted']!r}, MonitoringInterval {state['MonitoringInterval']!r}")
    assert re.fullmatch(r"db-[A-Z0-9]+", state["DbiResourceId"]), (
        f"DbiResourceId is shaped {state['DbiResourceId']!r}")
    configuration = {
        "Engine": state["Engine"],
        "DBInstanceClass": state["DBInstanceClass"],
        "AllocatedStorage": str(state["AllocatedStorage"]),
        "StorageEncrypted": state["StorageEncrypted"],
        "MonitoringInterval": state["MonitoringInterval"],
    }
    context_id = f"{label}-ctx"
    evaluation = cfg.start_resource_evaluation(
        EvaluationMode="PROACTIVE",
        EvaluationContext={"EvaluationContextIdentifier": context_id},
        ResourceDetails={"ResourceId": state["DbiResourceId"],
                         "ResourceType": "AWS::RDS::DBInstance",
                         "ResourceConfiguration": json.dumps(configuration),
                         "ResourceConfigurationSchemaType": "CFN_RESOURCE_SCHEMA"},
    )["ResourceEvaluationId"]
    assert isinstance(evaluation, str) and 1 <= len(evaluation) <= 128, (
        f"the evaluation id is not a 1-128 character string: {evaluation!r}")
    summary = _wait(lambda: cfg.get_resource_evaluation_summary(ResourceEvaluationId=evaluation),
                    lambda s: s["EvaluationStatus"]["Status"] != "IN_PROGRESS",
                    f"evaluation {evaluation} terminal", 180.0)
    outcome = (summary["EvaluationStatus"], summary["Compliance"],
               summary["ResourceDetails"]["ResourceId"])
    assert outcome == ({"Status": "FAILED", "FailureReason": _NO_PROACTIVE_RULE},
                       "NOT_APPLICABLE", state["DbiResourceId"]), (
        f"the evaluation of the live instance ended {outcome[:2]!r}")
    results = cfg.get_compliance_details_by_resource(
        ResourceEvaluationId=evaluation)["EvaluationResults"]
    assert results == [], f"a rule evaluated the instance proactively: {results!r}"

    # The instance is deleted here so its network can go within the teardown that follows.
    _delete_instance(rds, instance, max(60.0, (ctx.time_left() or 900.0) - 120.0))
    gone = _refusal(lambda: rds.describe_db_instances(DBInstanceIdentifier=instance))
    assert gone == ("DBInstanceNotFound", f"DBInstance {instance} not found."), (
        f"the deleted instance reads {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
