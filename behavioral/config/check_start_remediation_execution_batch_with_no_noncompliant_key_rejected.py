"""start-remediation-execution-batch-with-no-noncompliant-key-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-remediation-execution-batch-with-no-noncompliant-key-rejected"
GROUP = "remediation"
SERVICES = ["config"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_TERMINAL = ("SUCCEEDED", "FAILED")
_PACK_DELETE_TIMEOUT_S = 600.0
_SETTLE_TIMEOUT_S = 300.0
_NOT_NONCOMPLIANT = (
    "There are no non-compliant EvaluationResult for the resource(s) that are trying to be "
    "remediated. Please wait several minutes and try again when the resource(s) are non-compliant."
)


_INLINE_DOCUMENTS = {
    "AWS_ConfigRole": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AWSConfigRoleStatementID1",
                "Effect": "Allow",
                "Action": [
                    "config:BatchGet*",
                    "config:Describe*",
                    "config:Get*",
                    "config:List*",
                    "config:Put*",
                    "config:Select*"
                ],
                "Resource": "*"
            },
            {
                "Sid": "AWSConfigRoleStatementID2",
                "Effect": "Allow",
                "Action": [
                    "logs:DescribeAccountPolicies",
                    "logs:DescribeDeliveries",
                    "logs:DescribeDeliveryDestinations",
                    "logs:DescribeDeliverySources",
                    "logs:DescribeDestinations",
                    "logs:DescribeIndexPolicies",
                    "logs:DescribeLogGroups",
                    "logs:DescribeLogStreams",
                    "logs:DescribeLookupTables",
                    "logs:DescribeMetricFilters",
                    "logs:DescribeQueryDefinitions",
                    "logs:DescribeResourcePolicies",
                    "logs:DescribeSubscriptionFilters",
                    "logs:GetDataProtectionPolicy",
                    "logs:GetDelivery",
                    "logs:GetDeliveryDestination",
                    "logs:GetDeliveryDestinationPolicy",
                    "logs:GetDeliverySource",
                    "logs:GetIntegration",
                    "logs:GetLogAnomalyDetector",
                    "logs:GetLogDelivery",
                    "logs:GetScheduledQuery",
                    "logs:GetTransformer",
                    "logs:ListIntegrations",
                    "logs:ListLogAnomalyDetectors",
                    "logs:ListLogDeliveries",
                    "logs:ListScheduledQueries",
                    "logs:ListSourcesForS3TableIntegration",
                    "logs:ListTagsForResource",
                    "logs:ListTagsLogGroup",
                    "sqs:GetQueueAttributes",
                    "sqs:ListQueues",
                    "sqs:ListQueueTags",
                    "ssm:DescribeAssociation",
                    "ssm:DescribeAutomationExecutions",
                    "ssm:DescribeDocument",
                    "ssm:DescribeDocumentPermission",
                    "ssm:DescribeInstanceInformation",
                    "ssm:DescribeMaintenanceWindows",
                    "ssm:DescribeParameters",
                    "ssm:DescribePatchBaselines",
                    "ssm:GetAutomationExecution",
                    "ssm:GetDefaultPatchBaseline",
                    "ssm:GetDocument",
                    "ssm:GetMaintenanceWindow",
                    "ssm:GetPatchBaseline",
                    "ssm:GetResourcePolicies",
                    "ssm:GetServiceSetting",
                    "ssm:ListAssociations",
                    "ssm:ListDocuments",
                    "ssm:ListResourceDataSync",
                    "ssm:ListTagsForResource",
                    "tag:GetResources"
                ],
                "Resource": "*"
            },
            {
                "Sid": "AWSConfigRoleStatementID3",
                "Effect": "Allow",
                "Action": [
                    "sqs:GetQueueUrl",
                    "ssm:DescribeMaintenanceWindowTargets",
                    "ssm:DescribeMaintenanceWindowTasks",
                    "ssm:DescribeOpsItems",
                    "ssm:DescribeSessions",
                    "ssm:GetCloudConnector",
                    "ssm:GetOpsItem",
                    "ssm:GetOpsMetadata",
                    "ssm:ListCloudConnectors",
                    "ssm:ListOpsMetadata"
                ],
                "Resource": "*"
            },
            {
                "Sid": "ConfigLogStreamStatementID",
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogStream",
                    "logs:CreateLogGroup"
                ],
                "Resource": "arn:aws:logs:*:*:log-group:/aws/config/*"
            },
            {
                "Sid": "ConfigLogEventsStatementID",
                "Effect": "Allow",
                "Action": [
                    "logs:PutLogEvents"
                ],
                "Resource": "arn:aws:logs:*:*:log-group:/aws/config/*:log-stream:config-rule-evaluation/*"
            }
        ]
    }
}


def _inline_document(ctx, name: str) -> str:
    """The AWS-managed policy `name`, its statements cut to the services this check records, inline."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps(_INLINE_DOCUMENTS[name]).replace("arn:aws:", f"arn:{partition}:")


def _budget_s(ctx, cap_s):
    """cap_s, or less when the runner's remaining time is shorter, so a wait fails on its own terms."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _teardown(undo, *not_found):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, *, timeout_s, what):
    """Read until done(value) holds; raise naming the last value at the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {timeout_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _automation_role(ctx, iam, param_arn):
    """A role the remediation automation runs under, allowed only to write the check's parameter."""
    name = ctx.unique_name("sim2real-remed-none-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": ["ssm.amazonaws.com", "config.amazonaws.com"]},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ssm:PutParameter", "Resource": param_arn},
            {
                "Effect": "Allow",
                "Action": [
                    "ssm:StartAutomationExecution",
                    "ssm:GetAutomationExecution",
                    "ssm:DescribeAutomationExecutions",
                    "ssm:DescribeAutomationStepExecutions",
                ],
                "Resource": "*",
            },
            {"Effect": "Allow", "Action": ["iam:PassRole", "sts:AssumeRole"], "Resource": arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="write-marker", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-marker"), "NoSuchEntity"
    ))
    return arn


def _recorder_role(ctx, iam):
    """A role a configuration recorder names; the recorder is never started."""
    name = ctx.unique_name("sim2real-remed-none-rec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "config.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    managed = "AWS_ConfigRole"
    iam.put_role_policy(RoleName=name, PolicyName=managed,
                        PolicyDocument=_inline_document(ctx, managed))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=managed), "NoSuchEntity"
    ))
    return arn


def _own_recorder(ctx, cfg, role_arn):
    """Config rules need a customer managed recorder, of which a Region holds one: set any aside
    as a precondition, put it back afterwards, and create a stopped one of the check's own."""
    existing = [
        r for r in cfg.describe_configuration_recorders()["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    running = {
        s["name"] for s in cfg.describe_configuration_recorder_status()["ConfigurationRecordersStatus"]
        if s.get("recording")
    }
    keep = ("name", "roleARN", "recordingGroup", "recordingMode")

    def put_back():
        for rec in existing:
            cfg.put_configuration_recorder(
                ConfigurationRecorder={k: v for k, v in rec.items() if k in keep}
            )
            if rec["name"] in running:
                cfg.start_configuration_recorder(ConfigurationRecorderName=rec["name"])

    ctx.on_cleanup(put_back)
    for rec in existing:
        if rec["name"] in running:
            cfg.stop_configuration_recorder(ConfigurationRecorderName=rec["name"])
        cfg.delete_configuration_recorder(ConfigurationRecorderName=rec["name"])

    name = ctx.unique_name("sim2real-remed-none-")
    body = {
        "name": name,
        "roleARN": role_arn,
        "recordingGroup": {"allSupported": False, "resourceTypes": ["AWS::SSM::Parameter"]},
    }
    for attempt in range(10):
        try:
            cfg.put_configuration_recorder(ConfigurationRecorder=body)
            break
        except ClientError as exc:
            # A new role reaches Config's validation a little after IAM returns it.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name),
        "NoSuchConfigurationRecorderException",
    ))


def _pack_with_remediation(ctx, cfg, doc, role_arn, marker):
    """Deploy a conformance pack holding one process check, the rule kind a caller rates itself,
    and a manual remediation that hands the document the remediated key's resource id."""
    pack = ctx.unique_name("sim2real-remed-none-")
    rule = f"{pack}-review"
    # Conformance pack templates are YAML only.
    template = f"""Resources:
  ManualReview:
    Type: AWS::Config::ConfigRule
    Properties:
      ConfigRuleName: "{rule}"
      Source:
        Owner: AWS
        SourceIdentifier: AWS_CONFIG_PROCESS_CHECK
  WriteMarker:
    Type: AWS::Config::RemediationConfiguration
    DependsOn: ManualReview
    Properties:
      ConfigRuleName: "{rule}"
      TargetType: SSM_DOCUMENT
      TargetId: "{doc}"
      Automatic: false
      Parameters:
        AutomationAssumeRole:
          StaticValue:
            Values: ["{role_arn}"]
        MarkerName:
          StaticValue:
            Values: ["{marker}"]
        RemediatedId:
          ResourceValue:
            Value: RESOURCE_ID
"""
    cfg.put_conformance_pack(ConformancePackName=pack, TemplateBody=template)

    def gone():
        try:
            details = cfg.describe_conformance_pack_status(ConformancePackNames=[pack])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchConformancePackException":
                return True
            raise
        return not details["ConformancePackStatusDetails"]

    def drop_pack():
        try:
            cfg.delete_conformance_pack(ConformancePackName=pack)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchConformancePackException":
                return
            raise
        _until(gone, bool, timeout_s=_PACK_DELETE_TIMEOUT_S, what="the conformance pack's deletion")

    ctx.on_cleanup(drop_pack)

    def state():
        details = cfg.describe_conformance_pack_status(ConformancePackNames=[pack])
        return details["ConformancePackStatusDetails"][0]["ConformancePackState"]

    _until(state, lambda s: s == "CREATE_COMPLETE",
           timeout_s=_budget_s(ctx, 300.0), what="the conformance pack reaching CREATE_COMPLETE")
    rules = cfg.describe_conformance_pack_compliance(ConformancePackName=pack)[
        "ConformancePackRuleComplianceList"
    ]
    assert len(rules) == 1, f"the pack should hold one rule, it holds {len(rules)}"
    return rules[0]["ConfigRuleName"]


def _evaluate(cfg, rule, account, verdict):
    """Report the account's verdict on the process check."""
    cfg.put_external_evaluation(
        ConfigRuleName=rule,
        ExternalEvaluation={
            "ComplianceResourceType": "AWS::::Account",
            "ComplianceResourceId": account,
            "ComplianceType": verdict,
            "OrderingTimestamp": datetime.now(timezone.utc),
        },
    )


def _verdict(cfg, rule, account):
    results = cfg.get_compliance_details_by_config_rule(ConfigRuleName=rule)["EvaluationResults"]
    for r in results:
        q = r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
        if q.get("ResourceType") == "AWS::::Account" and q.get("ResourceId") == account:
            return r["ComplianceType"]
    return None


def _statuses(cfg, rule, key):
    return cfg.describe_remediation_execution_status(
        ConfigRuleName=rule, ResourceKeys=[key]
    )["RemediationExecutionStatuses"]


def _automations(ssm, doc):
    """Every automation execution started from the check's own document."""
    found = []
    token = None
    while True:
        extra = {"NextToken": token} if token else {}
        page = ssm.describe_automation_executions(
            Filters=[{"Key": "DocumentNamePrefix", "Values": [doc]}], **extra
        )
        found += [e for e in page["AutomationExecutionMetadataList"] if e["DocumentName"] == doc]
        token = page.get("NextToken")
        if not token:
            return found


def _settled_runs(ctx, ssm, doc):
    """The document's automation executions once at least one exists and none is still running."""
    busy = ("Pending", "InProgress", "Waiting", "Cancelling", "PendingApproval", "RunbookInProgress")
    return _until(lambda: _automations(ssm, doc),
                  lambda runs: bool(runs) and all(r["AutomationExecutionStatus"] not in busy for r in runs),
                  timeout_s=_budget_s(ctx, 240.0), what="the remediation automation finishing")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data", "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """StartRemediationExecution on a batch none of whose keys is NON_COMPLIANT (one rated COMPLIANT,
    one never rated) still answers 200 but refuses every key in FailedItems and starts nothing;
    once the rated key turns NON_COMPLIANT the identical batch runs it, and only it."""
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    account = ctx.account

    marker = ctx.unique_name("/sim2real/remed-none-")
    ssm.put_parameter(Name=marker, Value="untouched", Type="String", Tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=marker), "ParameterNotFound"))
    param_arn = ssm.get_parameter(Name=marker)["Parameter"]["ARN"]

    automation_role = _automation_role(ctx, iam, param_arn)
    recorder_role = _recorder_role(ctx, iam)

    doc = ctx.unique_name("sim2real-remed-none-")
    content = {
        "schemaVersion": "0.3",
        "assumeRole": "{{ AutomationAssumeRole }}",
        "parameters": {
            "AutomationAssumeRole": {"type": "String"},
            "MarkerName": {"type": "String"},
            "RemediatedId": {"type": "String"},
        },
        "mainSteps": [{
            "name": "StoreRemediatedId",
            "action": "aws:executeAwsApi",
            "inputs": {
                "Service": "ssm",
                "Api": "PutParameter",
                "Name": "{{ MarkerName }}",
                "Value": "{{ RemediatedId }}",
                "Type": "String",
                "Overwrite": True,
            },
        }],
    }
    ssm.create_document(
        Name=doc, DocumentType="Automation", DocumentFormat="JSON",
        Content=json.dumps(content), Tags=[_TAG],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    _own_recorder(ctx, cfg, recorder_role)
    rule = _pack_with_remediation(ctx, cfg, doc, automation_role, marker)

    _evaluate(cfg, rule, account, "COMPLIANT")
    _until(lambda: _verdict(cfg, rule, account), lambda v: v == "COMPLIANT",
           timeout_s=_budget_s(ctx, 120.0), what="the account's COMPLIANT verdict")

    rated = {"resourceType": "AWS::::Account", "resourceId": account}
    unrated = {"resourceType": "AWS::S3::Bucket", "resourceId": ctx.unique_name("sim2real-unrated-")}
    batch = [rated, unrated]

    def settle():
        _until(lambda: _statuses(cfg, rule, rated),
               lambda s: not s or s[0].get("State") in _TERMINAL,
               timeout_s=_SETTLE_TIMEOUT_S, what="the remediation reaching a terminal state")

    ctx.on_cleanup(settle)

    refused = cfg.start_remediation_execution(ConfigRuleName=rule, ResourceKeys=batch)
    got = (sorted(refused.get("FailedItems", []), key=lambda k: k["resourceType"]),
           refused.get("FailureMessage"))
    want = (sorted(batch, key=lambda k: k["resourceType"]), _NOT_NONCOMPLIANT)
    assert got == want, (
        f"a batch with no NON_COMPLIANT key should refuse every key with {_NOT_NONCOMPLIANT!r}; "
        f"got FailedItems {got[0]!r} and FailureMessage {got[1]!r}"
    )
    for key in batch:
        assert _statuses(cfg, rule, key) == [], (
            f"a refused {key['resourceType']} key has a remediation execution status"
        )
    assert _automations(ssm, doc) == [], "the refused batch started an automation execution"

    _evaluate(cfg, rule, account, "NON_COMPLIANT")
    _until(lambda: _verdict(cfg, rule, account), lambda v: v == "NON_COMPLIANT",
           timeout_s=_budget_s(ctx, 120.0), what="the account's NON_COMPLIANT verdict")

    accepted = cfg.start_remediation_execution(ConfigRuleName=rule, ResourceKeys=batch)
    assert accepted.get("FailedItems", []) == [unrated], (
        f"after the rated key turned NON_COMPLIANT only the unrated key should be refused, "
        f"got FailedItems {accepted.get('FailedItems')!r}"
    )
    # Both batches together start exactly one automation: the refused one started none.
    runs = _settled_runs(ctx, ssm, doc)
    assert [r["AutomationExecutionStatus"] for r in runs] == ["Success"], (
        f"the refused batch and the accepted one together should start one automation that "
        f"succeeds, got {[r['AutomationExecutionStatus'] for r in runs]!r}"
    )
    stored = ssm.get_parameter(Name=marker)["Parameter"]["Value"]
    assert stored == account, (
        f"the automation stored {len(stored)} characters, not the accepted key's resource id"
    )
    _until(lambda: _statuses(cfg, rule, rated),
           lambda s: bool(s) and s[0].get("State") in _TERMINAL,
           timeout_s=_budget_s(ctx, 180.0), what="the accepted key's tracked remediation ending")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
