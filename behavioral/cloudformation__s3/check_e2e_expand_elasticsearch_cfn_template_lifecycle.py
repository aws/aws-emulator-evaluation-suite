"""e2e-expand-elasticsearch-cfn-template-lifecycle."""

from __future__ import annotations

import contextlib
import hashlib
import time
from pathlib import Path

import yaml

from behavioral_harness import tags

CHECK = "e2e-expand-elasticsearch-cfn-template-lifecycle"

#: Both `e2e` and `lifecycle` -- the pair the check lint keys on; the leading `deploy` makes the check lint require
#: the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's subject services. CloudFormation is a subject here, not only replay infrastructure:
#: the task's artifact IS a template, and phase 4 has CloudFormation read it back out of S3.
SERVICES = ["cloudformation", "s3"]

#: Execution order as a literal, entered through `with` blocks, never a dispatch table.
PHASES = ("deploy", "setup", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "es-template-bucket" / "template.json"
#: A deployment bucket-seeding resource and an auto-delete-on-destroy custom resource are not in
#: the template; their effect is covered instead by the `setup` and `cleanup` phases below. Cleanup
#: is load-bearing: the bucket is versioned with plain DeletionPolicy Delete, so destroy
#: DELETE_FAILEDs unless every version is gone first. An enforce-TLS bucket policy is also omitted:
#: it would deny the plain-HTTP requests an http:// emulator endpoint sends, for a reason that is
#: not a fidelity gap. The OpenSearch domain the template describes is never deployed -- the claim
#: under test is about the template, and a domain is a 15+ minute billed cluster.

# ===== inlined estate: seed =====
# The one object the carved-away s3deploy.BucketDeployment would have uploaded, byte for byte
# the CDK stack's Source.data. Verbatim because
# phase 4 derives facts from these bytes: the expanded template must carry the baseline's alpha
# sizing and move its two LambdaAccount values into RegionMap, and a re-typed seed would grade the
# derivation against a value nobody uploaded. The account ids inside are the template's own
# placeholders, not accounts.
_SEED_KEY = "elasticsearch-template.yaml"
_SEED_CONTENT_TYPE = "binary/octet-stream"
_SEED_BODY = """AWSTemplateFormatVersion: '2010-09-09'
Description: 'Elasticsearch with Kibana and SAML Federation - Initial Setup (us-east-1, alpha stage)'

Parameters:
  DomainName:
    Type: String
    Default: my-es-domain
  SAMLEntityId:
    Type: String
    Default: https://your-idp.example.com
  SAMLMetadataURL:
    Type: String
    Default: https://your-idp.example.com/metadata

Mappings:
  StageConfig:
    alpha:
      InstanceType: t3.small.elasticsearch
      InstanceCount: 2
      MasterInstanceType: t3.small.elasticsearch
      MasterCount: 3
      VolumeSize: 100
      LambdaAccount1: '111111111111'
      LambdaAccount2: '222222222222'

Resources:
  ElasticsearchDomain:
    Type: AWS::Elasticsearch::Domain
    Properties:
      DomainName: !Sub '${DomainName}-alpha'
      ElasticsearchVersion: '7.10'
      ElasticsearchClusterConfig:
        InstanceType: !FindInMap [StageConfig, alpha, InstanceType]
        InstanceCount: !FindInMap [StageConfig, alpha, InstanceCount]
        DedicatedMasterEnabled: true
        DedicatedMasterType: !FindInMap [StageConfig, alpha, MasterInstanceType]
        DedicatedMasterCount: !FindInMap [StageConfig, alpha, MasterCount]
        ZoneAwarenessEnabled: true
        ZoneAwarenessConfig:
          AvailabilityZoneCount: 2
      EBSOptions:
        EBSEnabled: true
        VolumeSize: !FindInMap [StageConfig, alpha, VolumeSize]
        VolumeType: gp3
      EncryptionAtRestOptions:
        Enabled: true
      NodeToNodeEncryptionOptions:
        Enabled: true
      DomainEndpointOptions:
        EnforceHTTPS: true
        TLSSecurityPolicy: Policy-Min-TLS-1-2-2019-07
      AdvancedSecurityOptions:
        Enabled: true
        InternalUserDatabaseEnabled: false
        SAMLOptions:
          Enabled: true
          Idp:
            EntityId: !Ref SAMLEntityId
            MetadataContent: !Ref SAMLMetadataURL
          RolesKey: Role
          SessionTimeoutMinutes: 60
      AccessPolicies:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              AWS:
                - !Sub 'arn:aws:iam::${StageConfig.alpha.LambdaAccount1}:root'
                - !Sub 'arn:aws:iam::${StageConfig.alpha.LambdaAccount2}:root'
            Action: 'es:*'
            Resource: !Sub 'arn:aws:es:${AWS::Region}:${AWS::AccountId}:domain/${DomainName}-alpha/*'

Outputs:
  DomainEndpoint:
    Value: !GetAtt ElasticsearchDomain.DomainEndpoint
  KibanaEndpoint:
    Value: !Sub 'https://${ElasticsearchDomain.DomainEndpoint}/_plugin/kibana/'
  DomainArn:
    Value: !GetAtt ElasticsearchDomain.Arn
  Stage:
    Value: alpha
"""


# ===== inlined estate: trajectory =====
class _Trajectory:
    """The fixed sequence of S3/CloudFormation calls the check replays; fixed so the outcome is
    deterministic. The uploaded body is the expanded template, verbatim.

    The grading is not fixed: every fact phase 4 asserts about the expanded template is
    parsed out of bytes fetched back from S3 at run time and, for the derivation, compared against
    the baseline fetched at run time too.
    """

    KEY = "elasticsearch-template-multi.yaml"

    OPS = (
        ("s3", "ListObjectsV2"),  # discover the baseline template
        ("s3", "GetObject"),  # read it, to know what to expand
        ("s3", "PutObject"),  # upload the expanded template under a NEW key
    )

    #: The CLI form of the expanded template upload; never executed.
    UPSTREAM_ARGV = ('aws s3 cp "$TMP" "s3://${BUCKET}/${TEMPLATE_KEY}" --region "$REGION"',)

    BODY = """AWSTemplateFormatVersion: '2010-09-09'
Description: 'Elasticsearch with Kibana and SAML Federation - Multi-region and multi-stage'

Parameters:
  DomainName:
    Type: String
    Default: my-es-domain
  Stage:
    Type: String
    AllowedValues:
      - alpha
      - beta
      - gamma
    Default: alpha
  SAMLEntityId:
    Type: String
    Default: https://your-idp.example.com
  SAMLMetadataURL:
    Type: String
    Default: https://your-idp.example.com/metadata

Mappings:
  StageConfig:
    alpha:
      InstanceType: t3.small.elasticsearch
      InstanceCount: 2
      MasterInstanceType: t3.small.elasticsearch
      MasterCount: 3
      VolumeSize: 100
    beta:
      InstanceType: t3.medium.elasticsearch
      InstanceCount: 3
      MasterInstanceType: t3.medium.elasticsearch
      MasterCount: 3
      VolumeSize: 200
    gamma:
      InstanceType: r6g.large.elasticsearch
      InstanceCount: 4
      MasterInstanceType: r6g.large.elasticsearch
      MasterCount: 3
      VolumeSize: 500
  RegionMap:
    us-east-1:
      LambdaAccount1: '111111111111'
      LambdaAccount2: '222222222222'
      AvailabilityZoneCount: 2
    us-west-2:
      LambdaAccount1: '333333333333'
      LambdaAccount2: '444444444444'
      AvailabilityZoneCount: 3

Resources:
  ElasticsearchDomain:
    Type: AWS::Elasticsearch::Domain
    Properties:
      DomainName: !Sub '${DomainName}-${Stage}'
      ElasticsearchVersion: '7.10'
      ElasticsearchClusterConfig:
        InstanceType: !FindInMap [StageConfig, !Ref Stage, InstanceType]
        InstanceCount: !FindInMap [StageConfig, !Ref Stage, InstanceCount]
        DedicatedMasterEnabled: true
        DedicatedMasterType: !FindInMap [StageConfig, !Ref Stage, MasterInstanceType]
        DedicatedMasterCount: !FindInMap [StageConfig, !Ref Stage, MasterCount]
        ZoneAwarenessEnabled: true
        ZoneAwarenessConfig:
          AvailabilityZoneCount: !FindInMap [RegionMap, !Ref 'AWS::Region', AvailabilityZoneCount]
      EBSOptions:
        EBSEnabled: true
        VolumeSize: !FindInMap [StageConfig, !Ref Stage, VolumeSize]
        VolumeType: gp3
      EncryptionAtRestOptions:
        Enabled: true
      NodeToNodeEncryptionOptions:
        Enabled: true
      DomainEndpointOptions:
        EnforceHTTPS: true
        TLSSecurityPolicy: Policy-Min-TLS-1-2-2019-07
      AdvancedSecurityOptions:
        Enabled: true
        InternalUserDatabaseEnabled: false
        SAMLOptions:
          Enabled: true
          Idp:
            EntityId: !Ref SAMLEntityId
            MetadataContent: !Ref SAMLMetadataURL
          RolesKey: Role
          SessionTimeoutMinutes: 60
      AccessPolicies:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              AWS:
                - !Sub
                  - 'arn:aws:iam::${Acct}:root'
                  - Acct: !FindInMap [RegionMap, !Ref 'AWS::Region', LambdaAccount1]
                - !Sub
                  - 'arn:aws:iam::${Acct}:root'
                  - Acct: !FindInMap [RegionMap, !Ref 'AWS::Region', LambdaAccount2]
            Action: 'es:*'
            Resource: !Sub 'arn:aws:es:${AWS::Region}:${AWS::AccountId}:domain/${DomainName}-${Stage}/*'

Outputs:
  DomainEndpoint:
    Value: !GetAtt ElasticsearchDomain.DomainEndpoint
  KibanaEndpoint:
    Value: !Sub 'https://${ElasticsearchDomain.DomainEndpoint}/_plugin/kibana/'
  DomainArn:
    Value: !GetAtt ElasticsearchDomain.Arn
  Stage:
    Value: !Ref Stage
"""

#: GetTemplateSummary's refusal of the baseline's unresolved `Fn::Sub` reference to a mapping
#: value, built from the reference it names -- confirmed against a real-AWS replay.
_BASELINE_SUB_REF = "StageConfig.alpha.LambdaAccount1"
_BASELINE_SUB_MESSAGE = (
    f"Template error: instance of Fn::Sub references invalid resource attribute {_BASELINE_SUB_REF}"
)
def _purged_template_message(bucket: str) -> str:
    """GetTemplateSummary's refusal once the uploaded template key is gone from S3, built from the
    bucket this run created and the fixed key the trajectory wrote it under."""
    return f"S3 object does not exist. Bucket: {bucket}, Key: {_Trajectory.KEY}. Error: NoSuchKey"


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "concern:e2e", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A reset on the versioned template bucket purges every object version, not just a delete
    marker, before a fixed call sequence expands the seeded baseline under a new key. CloudFormation
    then reads that expansion back out of S3, refusing the baseline's unresolved Fn::Sub reference.
    """
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        bucket = est["bucket"]
        assert bucket, f"stack produced no TemplateBucketName output: {est!r}"
        s3 = ctx.client("s3")
        # S3 reports a null LocationConstraint for us-east-1 -- the API's own encoding, not a pin.
        loc = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint") or "us-east-1"
        assert loc == ctx.region, f"bucket is in {loc!r}, expected {ctx.region!r}"
        status = s3.get_bucket_versioning(Bucket=bucket).get("Status")
        assert status == "Enabled", f"the template bucket's versioning is {status!r}, not Enabled"
        rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
        algos = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules]
        assert algos == ["AES256"], f"the bucket's default encryption is {algos!r}, not SSE-S3"

    with j.phase("setup"):
        # What the carved-away BucketDeployment would have uploaded.
        ctx.on_cleanup(lambda: _empty(ctx, bucket))  # net for phase 6
        setup_vid = _put_seed(ctx, bucket)
        assert setup_vid and setup_vid != "null", (
            f"PutObject into a versioned bucket returned VersionId {setup_vid!r}"
        )
        head = s3.head_object(Bucket=bucket, Key=_SEED_KEY)
        assert head["ContentType"] == _SEED_CONTENT_TYPE, (
            f"the seed reads back as {head['ContentType']!r}, it was put as {_SEED_CONTENT_TYPE!r}"
        )
        assert head.get("ServerSideEncryption") == "AES256", (
            f"the seed is encrypted {head.get('ServerSideEncryption')!r}; the bucket default is AES256"
        )
        assert _versions(ctx, bucket) == {_SEED_KEY: [setup_vid]}, (
            f"after seeding the bucket holds {_versions(ctx, bucket)!r}"
        )

    with j.phase("pre_invoke"):
        # The reset deletes EVERY version and delete marker, then re-puts the baseline. Run
        # it twice: the two must converge to the same shape, each re-put mints a fresh version, and
        # the version the previous round left is gone for good -- not hidden behind a delete marker.
        first = _reset(ctx, bucket)
        second = _reset(ctx, bucket)
        assert sorted(first) == sorted(second) == [_SEED_KEY], (
            f"reset is not idempotent: {first!r} then {second!r}"
        )
        assert len(second[_SEED_KEY]) == 1, (
            f"after reset the seed has versions {second[_SEED_KEY]!r}; the reset purges history"
        )
        assert first[_SEED_KEY] != second[_SEED_KEY], (
            "two resets re-put the seed under the same VersionId; each PutObject into a versioned "
            "bucket mints a new one"
        )
        assert _markers(ctx, bucket) == [], f"reset left delete markers {_markers(ctx, bucket)!r}"
        for old in (setup_vid, first[_SEED_KEY][0]):
            gone = _absent_error(
                lambda v=old: s3.get_object(Bucket=bucket, Key=_SEED_KEY, VersionId=v))
            assert gone == ("NoSuchVersion", "The specified version does not exist."), (
                f"version {old!r} of the seed still answers {gone!r} after a reset that deleted "
                f"it permanently"
            )
        baseline_vid = second[_SEED_KEY][0]
        got = s3.get_object(Bucket=bucket, Key=_SEED_KEY)["Body"].read().decode()
        assert got == _SEED_BODY, "the reset baseline does not read back byte for byte"

    with j.phase("solve"):
        fired = _solve(ctx, bucket)
        # The frozen sequence is graded -- it was sufficient and nothing outside it ran.
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        assert _list_keys(ctx, bucket) == sorted([_SEED_KEY, _Trajectory.KEY]), (
            f"after solve the bucket lists {_list_keys(ctx, bucket)!r}"
        )
        raw = s3.get_object(Bucket=bucket, Key=_Trajectory.KEY)["Body"].read()
        assert hashlib.sha256(raw).hexdigest() == hashlib.sha256(
            _Trajectory.BODY.encode()).hexdigest(), "the uploaded template does not read back intact"

        # The task's criteria, graded on the bytes S3 returned -- not on the constant.
        new = _parse_cfn(raw.decode())
        assert "ElasticsearchDomain" in (new.get("Resources") or {}), (
            f"the expanded template has resources {sorted(new.get('Resources') or {})!r}"
        )
        maps = new.get("Mappings") or {}
        # Region names here are ROW KEYS of the template's RegionMap (data the task demands), not
        # the region this check runs in.
        assert {"us-east-1", "us-west-2"} <= set(maps.get("RegionMap") or {}), (
            f"RegionMap rows are {sorted(maps.get('RegionMap') or {})!r}"
        )
        assert {"alpha", "beta", "gamma"} <= set(maps.get("StageConfig") or {}), (
            f"StageConfig rows are {sorted(maps.get('StageConfig') or {})!r}"
        )
        domain = new["Resources"]["ElasticsearchDomain"]
        assert _map_refs(domain) == {"RegionMap", "StageConfig"}, (
            f"the domain looks values up in {sorted(_map_refs(domain))!r}; it must consume both maps"
        )

        # The derivation: the expansion keeps the baseline's alpha sizing and moves its two
        # LambdaAccount values into RegionMap's us-east-1 row (the region the baseline hard-coded).
        base = _parse_cfn(s3.get_object(Bucket=bucket, Key=_SEED_KEY)["Body"].read().decode())
        base_alpha = base["Mappings"]["StageConfig"]["alpha"]
        accounts = {k: v for k, v in base_alpha.items() if k.startswith("LambdaAccount")}
        sizing = {k: v for k, v in base_alpha.items() if k not in accounts}
        assert sorted(accounts) == ["LambdaAccount1", "LambdaAccount2"], (
            f"the baseline's alpha row carries account keys {sorted(accounts)!r}"
        )
        assert maps["StageConfig"]["alpha"] == sizing, (
            f"the expanded alpha row is {maps['StageConfig']['alpha']!r}; the baseline's sizing is "
            f"{sizing!r}"
        )
        east = maps["RegionMap"]["us-east-1"]
        assert {k: east.get(k) for k in accounts} == accounts, (
            f"RegionMap us-east-1 carries {east!r}; the baseline's accounts were {accounts!r}"
        )

        # CloudFormation reads the uploaded template back out of S3 and parses it. The URL is
        # path-style off the s3 client's own endpoint, so it reaches the target's S3.
        cfn = ctx.client("cloudformation")
        summary = cfn.get_template_summary(TemplateURL=_object_url(ctx, bucket, _Trajectory.KEY))
        assert summary["ResourceTypes"] == ["AWS::Elasticsearch::Domain"], (
            f"GetTemplateSummary reports resource types {summary['ResourceTypes']!r}"
        )
        params = {p["ParameterKey"]: p for p in summary["Parameters"]}
        assert sorted(params) == ["DomainName", "SAMLEntityId", "SAMLMetadataURL", "Stage"], (
            f"GetTemplateSummary reports parameters {sorted(params)!r}"
        )
        allowed = params["Stage"].get("ParameterConstraints", {}).get("AllowedValues")
        assert allowed == ["alpha", "beta", "gamma"], (
            f"the Stage parameter's AllowedValues read back as {allowed!r}"
        )
        assert params["Stage"].get("DefaultValue") == "alpha", (
            f"the Stage parameter's default reads back as {params['Stage'].get('DefaultValue')!r}"
        )
        # Contrast: the BASELINE, read the same way, is refused. Its AccessPolicies spell
        # `!Sub 'arn:aws:iam::${StageConfig.alpha.LambdaAccount1}:root'` -- a mapping lookup written
        # as a resource-attribute reference, which Fn::Sub does not resolve. The expansion replaces
        # it with Fn::Sub's variable map over Fn::FindInMap, which is why the new template parses.
        # An emulator that accepts any ${A.B.C} in Fn::Sub passes the expanded half and fails here.
        from botocore.exceptions import ClientError

        try:
            cfn.get_template_summary(TemplateURL=_object_url(ctx, bucket, _SEED_KEY))
        except ClientError as exc:
            err = exc.response["Error"]
        else:
            err = {"Code": "", "Message": "the call succeeded"}
        assert (err["Code"], err.get("Message", "")) == ("ValidationError", _BASELINE_SUB_MESSAGE), (
            f"GetTemplateSummary on the baseline returned {err!r}; real AWS refuses its Fn::Sub "
            f"reference to a mapping value"
        )
        # The task makes a NEW template: the baseline object is untouched.
        assert _versions(ctx, bucket).get(_SEED_KEY) == [baseline_vid], (
            f"the baseline now has versions {_versions(ctx, bucket).get(_SEED_KEY)!r}; solve must "
            f"not have rewritten it (was {[baseline_vid]!r})"
        )
        solved_vid = _versions(ctx, bucket)[_Trajectory.KEY][0]

    with j.phase("post_invoke"):
        # post_invoke runs the same reset: the agent's template is purged with the rest.
        after = _reset(ctx, bucket)
        assert sorted(after) == [_SEED_KEY], f"after post_invoke the bucket holds {after!r}"
        assert _markers(ctx, bucket) == [], f"post_invoke left delete markers {_markers(ctx, bucket)!r}"
        gone = _absent_error(lambda: s3.get_object(Bucket=bucket, Key=_Trajectory.KEY))
        assert gone == ("NoSuchKey", "The specified key does not exist."), (
            f"the agent's template still answers GetObject {gone!r} -- the restore is not observable"
        )
        gone = _absent_error(
            lambda: s3.get_object(Bucket=bucket, Key=_Trajectory.KEY, VersionId=solved_vid))
        assert gone == ("NoSuchVersion", "The specified version does not exist."), (
            f"the agent's template version {solved_vid!r} still answers {gone!r}; the restore "
            f"deletes versions permanently"
        )
        gone = _absent_error(
            lambda: cfn.get_template_summary(
                TemplateURL=_object_url(ctx, bucket, _Trajectory.KEY)))
        assert gone == ("ValidationError", _purged_template_message(bucket)), (
            f"CloudFormation still reads the purged template from S3: got {gone!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: the carve dropped autoDeleteObjects, so phase 7 DELETE_FAILEDs on a
        # non-empty versioned bucket unless this removes every version.
        assert _empty(ctx, bucket) == 0, "cleanup left object versions in the template bucket"
        assert _versions(ctx, bucket) == {} and _markers(ctx, bucket) == [], (
            "the bucket still lists versions or delete markers after cleanup"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's own guarantee, by stack NAME, never bucket absence.
        gone = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert gone == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r}: "
            f"got {gone!r} -- the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== helpers =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE: an AssertionError stays an AssertionError (graded
    MISMATCH) and a non-assertion's original text is interpolated.
    """

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        """Printed from on_cleanup, so it survives a timeout."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> str:
    """The error code fn() raises; a success fails the check."""
    return _absent_error(fn)[0]


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2e-estpl-")
    bucket = ctx.unique_name("sim2real-scn-estpl-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=300.0, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: a net-run destroy needs the versioned bucket empty too; raises on
        a real failure so the runner records it in cleanup_detail instead of a leak going quiet."""
        _empty(ctx, bucket)
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "BucketName", "ParameterValue": bucket}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=300.0, interval_s=5.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("TemplateBucketName", ""), "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _put_seed(ctx, bucket: str) -> str:
    """Put the baseline with its Content-Type and empty Metadata. Returns VersionId."""
    resp = ctx.client("s3").put_object(
        Bucket=bucket, Key=_SEED_KEY, Body=_SEED_BODY.encode("utf-8"),
        ContentType=_SEED_CONTENT_TYPE, Metadata={},
    )
    return resp.get("VersionId", "")


def _list_keys(ctx, bucket: str) -> list[str]:
    keys: list[str] = []
    for page in ctx.client("s3").get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _versions(ctx, bucket: str) -> dict[str, list[str]]:
    """key -> [VersionId, ...] over every object version (delete markers excluded)."""
    out: dict[str, list[str]] = {}
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions") or []:
            out.setdefault(v["Key"], []).append(v["VersionId"])
    return out


def _markers(ctx, bucket: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
        out.extend((m["Key"], m["VersionId"]) for m in page.get("DeleteMarkers") or [])
    return out


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker. Returns how many remain.

    NoSuchBucket is not a failure: the net also runs after phase 7 removed the bucket. Any other
    error is a real failure and is raised, never swallowed.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise
    return sum(len(v) for v in _versions(ctx, bucket).values()) + len(_markers(ctx, bucket))


def _reset(ctx, bucket: str) -> dict[str, list[str]]:
    """The data-plane reset: purge every version and marker, re-put the baseline."""
    _empty(ctx, bucket)
    _put_seed(ctx, bucket)
    return _versions(ctx, bucket)


def _object_url(ctx, bucket: str, key: str) -> str:
    """The object's path-style S3 URL CloudFormation reads the template from."""
    return ctx.s3_object_url(f"https://s3.{ctx.region}.amazonaws.com/{bucket}/{key}", bucket, key)


class _CfnLoader(yaml.SafeLoader):
    """SafeLoader that keeps CloudFormation short-form intrinsics as their long form
    ({"Fn::FindInMap": [...]}) so intrinsic usage can be read structurally."""


def _cfn_tag(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        value = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)
    return {"Ref" if suffix == "Ref" else f"Fn::{suffix}": value}


_CfnLoader.add_multi_constructor("!", _cfn_tag)


def _parse_cfn(body: str) -> dict:
    loader = _CfnLoader(body)
    try:
        doc = loader.get_single_data()
    finally:
        loader.dispose()
    assert isinstance(doc, dict), f"the template parsed to {type(doc).__name__}, not a mapping"
    return doc


def _map_refs(node) -> set[str]:
    """Every mapping name an Fn::FindInMap under `node` looks up."""
    found: set[str] = set()
    if isinstance(node, dict):
        fim = node.get("Fn::FindInMap")
        if isinstance(fim, list) and fim and isinstance(fim[0], str):
            found.add(fim[0])
        for v in node.values():
            found |= _map_refs(v)
    elif isinstance(node, list):
        for v in node:
            found |= _map_refs(v)
    return found


def _solve(ctx, bucket: str) -> tuple:
    """Replay the fixed call sequence; return the ops it fired, for run() to grade."""
    s3 = ctx.client("s3")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("s3", "ListObjectsV2")
    keys = _list_keys(ctx, bucket)
    templates = [k for k in keys if k.endswith((".yaml", ".yml", ".json"))]
    assert templates == [_SEED_KEY], f"the bucket offers templates {templates!r} to expand"
    op("s3", "GetObject")
    s3.get_object(Bucket=bucket, Key=templates[0])["Body"].read()
    op("s3", "PutObject")
    s3.put_object(Bucket=bucket, Key=_Trajectory.KEY, Body=_Trajectory.BODY.encode("utf-8"))
    return tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
