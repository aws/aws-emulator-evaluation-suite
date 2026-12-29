"""run-job-flow-kerberos-attributes-without-kerberos-security-configuration-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-job-flow-kerberos-attributes-without-kerberos-security-configuration-rejected"
GROUP = "kerberos"
SERVICES = ["emr"]

RELEASE = "emr-7.1.0"
KDC_DOC = {"AuthenticationConfiguration": {"KerberosConfiguration": {
    "Provider": "ClusterDedicatedKdc",
    "ClusterDedicatedKdcConfiguration": {"TicketLifetimeInHours": 24}}}}
SSE_ONLY_DOC = {"EncryptionConfiguration": {
    "EnableInTransitEncryption": False,
    "EnableAtRestEncryption": True,
    "AtRestEncryptionConfiguration": {"S3EncryptionConfiguration": {"EncryptionMode": "SSE-S3"}}}}
EC2_TRUST = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
    "Action": "sts:AssumeRole"}]})


def _gone_ok(undo, code: str, marker: str = ""):
    """A cleanup running ``undo()`` that accepts only ``code`` (and ``marker`` in its message)."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == code and marker in err.get("Message", ""):
                return
            raise
    return go


def _refusal(call) -> tuple[str, str]:
    """(code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"RunJobFlow was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunJobFlow pairs KerberosAttributes with a Kerberos security configuration: attributes with no
    configuration, with an encryption-only one, or a Kerberos one with no attributes are refused.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-kerberos-configure-settings.html
    Reference: https://docs.aws.amazon.com/emr/latest/APIReference/API_KerberosAttributes.html
    """
    emr = ctx.client("emr")
    iam = ctx.client("iam")
    started = datetime.now(timezone.utc) - timedelta(minutes=2)
    launched: list[str] = []

    profile = ctx.unique_name("sim2real-krb-node-")
    iam.create_role(RoleName=profile, AssumeRolePolicyDocument=EC2_TRUST,
                    Tags=[{"Key": "sim2real", "Value": CHECK[:200]}])
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=profile), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=profile,
                                Tags=[{"Key": "sim2real", "Value": CHECK[:200]}])
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=profile)
    ctx.on_cleanup(_gone_ok(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=profile, RoleName=profile), "NoSuchEntity"))

    kdc_conf = ctx.unique_name("sim2real-krb-kdc-")
    emr.create_security_configuration(Name=kdc_conf, SecurityConfiguration=json.dumps(KDC_DOC))
    ctx.on_cleanup(_gone_ok(lambda: emr.delete_security_configuration(Name=kdc_conf),
                            "InvalidRequestException", "does not exist"))
    sse_conf = ctx.unique_name("sim2real-krb-sse-")
    emr.create_security_configuration(Name=sse_conf, SecurityConfiguration=json.dumps(SSE_ONLY_DOC))
    ctx.on_cleanup(_gone_ok(lambda: emr.delete_security_configuration(Name=sse_conf),
                            "InvalidRequestException", "does not exist"))

    stored = json.loads(emr.describe_security_configuration(Name=kdc_conf)["SecurityConfiguration"])
    provider = stored["AuthenticationConfiguration"]["KerberosConfiguration"]["Provider"]
    assert provider == "ClusterDedicatedKdc", f"the Kerberos configuration reads back {stored!r}"

    def _end_any_launched() -> None:
        ids = [c["Id"]
               for page in emr.get_paginator("list_clusters").paginate(CreatedAfter=started)
               for c in page["Clusters"] if c["Name"] in launched]
        if ids:
            emr.terminate_job_flows(JobFlowIds=ids)
    # Registered before any launch and run first: ends any cluster a wrongly accepted request made.
    ctx.on_cleanup(_end_any_launched)

    # The service role is never created: no cluster can launch instances even if one were accepted.
    absent_service_role = ctx.unique_name("sim2real-krb-norole-")
    attributes = {"Realm": "EC2.INTERNAL", "KdcAdminPassword": "Kdc-Admin-Pass-42"}

    def _launch(**extra) -> tuple[str, str]:
        name = ctx.unique_name("sim2real-krb-cl-")
        launched.append(name)
        request = dict(
            Name=name, ReleaseLabel=RELEASE, ServiceRole=absent_service_role, JobFlowRole=profile,
            Instances={"InstanceCount": 1, "MasterInstanceType": "m5.xlarge",
                       "KeepJobFlowAliveWhenNoSteps": False},
            Tags=[{"Key": "sim2real", "Value": CHECK[:200]}], **extra)
        # A new instance profile is reported invalid until it reaches EMR.
        for attempt in range(8):
            got = _refusal(lambda: emr.run_job_flow(**request))
            if got != ("ValidationException", f"Invalid InstanceProfile: {profile}."):
                return got
            time.sleep(min(2.0 * (attempt + 1), 10.0))
        return got

    no_conf = _launch(KerberosAttributes=attributes)
    assert no_conf == ("ValidationException",
                       "Security configuration is required to set Kerberos attributes."), (
        f"Kerberos attributes with no security configuration gave {no_conf!r}")

    sse_only = _launch(KerberosAttributes=attributes, SecurityConfiguration=sse_conf)
    assert sse_only == (
        "ValidationException",
        "Security configuration with Kerberos configuration is required to set Kerberos attributes."), (
        f"Kerberos attributes beside an encryption-only configuration gave {sse_only!r}")

    no_attrs = _launch(SecurityConfiguration=kdc_conf)
    assert no_attrs == ("ValidationException", "Enabling Kerberos requires Kerberos attributes."), (
        f"a Kerberos security configuration with no Kerberos attributes gave {no_attrs!r}")

    made = sorted(c["Name"]
                  for page in emr.get_paginator("list_clusters").paginate(CreatedAfter=started)
                  for c in page["Clusters"] if c["Name"] in launched)
    assert made == [], f"refused requests left {len(made)} cluster(s) behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
