"""e2e-opensearch-cognito-alb-timeout-diagnosis-lifecycle."""

from __future__ import annotations

import contextlib
import datetime
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-opensearch-cognito-alb-timeout-diagnosis-lifecycle"

#: A whole-task deploy lifecycle: needs the deployments/ sibling and destroy-before-apply ordering.
GROUP = "deploy-e2e-lifecycle"

#: The subject services. cloudformation is the deploy front-end; acm, cognito-idp,
#: cognito-identity and iam are surrounding resources, not the subject.
SERVICES = ["ec2", "elbv2", "opensearch"]

#: No pre/post-invoke hooks, but a setup step outside the stack, so the lifecycle is five phases.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

#: An OpenSearch VPC domain behind CloudFormation takes 15-25 min to create and 5-15 min to
#: delete. Ceilings to fail at, never asserted latencies.
_DEPLOY_DEADLINE_S = 2100
_DESTROY_DEADLINE_S = 1500

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "opensearch-cognito-alb" / "template.json"

#: Values the setup step pins.
_LISTENER_SSL_POLICY = "ELBSecurityPolicy-TLS13-1-2-2021-06"
_CALLBACK_PATH = "/_dashboards/app/home"
_TLS_POLICY = "Policy-Min-TLS-1-2-2019-07"


class _Trajectory:
    """The fixed read-only diagnosis, as SDK operations in order.

    The four CLI `describe-domain` queries in UPSTREAM_ARGV are one DescribeDomain here, read four
    ways; the argv is reference only and never executed."""

    OPS = (
        ("opensearch", "DescribeDomain"),
        ("elbv2", "DescribeLoadBalancers"),
    )
    UPSTREAM_ARGV = (
        "aws opensearch describe-domain --domain-name $DOMAIN "
        "--query DomainStatus.DomainEndpointOptions.CustomEndpointEnabled --output text",
        "aws opensearch describe-domain --domain-name $DOMAIN "
        "--query DomainStatus.CognitoOptions.Enabled --output text",
        "aws opensearch describe-domain --domain-name $DOMAIN "
        "--query DomainStatus.Endpoints.vpc --output text",
        "aws opensearch describe-domain --domain-name $DOMAIN "
        "--query DomainStatus.VPCOptions.VPCId --output text",
        "aws elbv2 describe-load-balancers "
        "--query \"LoadBalancers[?VpcId=='${VPC_ID}' && Scheme=='internal'].DNSName | [0]\"",
    )


@tags("axis:happy-path", "concern:e2e", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A Cognito-auth VPC OpenSearch domain and internal ALB deploy, an idempotent setup wires the
    ALB to the domain's ENIs, a read-only diagnosis finds no custom endpoint and the fix target ALB,
    cleanup releases the setup side effects, and the stack destroys cleanly, in that order."""
    assert not _cloudformation_unavailable(ctx), (
        "CloudFormation does not answer on this target; the lifecycle's deploy front-end is missing"
    )
    tok = ctx.unique_name("sim2real-os-")
    osc, elb, ec2 = ctx.client("opensearch"), ctx.client("elbv2"), ctx.client("ec2")
    idp, acm = ctx.client("cognito-idp"), ctx.client("acm")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout
    side = _SetupEffects(ctx, tok)

    with j.phase("deploy"):
        est = _deploy_estate(ctx, tok)
        out = est["outputs"]
        want_out = {"VpcId", "OpenSearchDomainName", "OpenSearchDomainEndpoint", "OpenSearchDomainArn",
                    "UserPoolId", "UserPoolClientId", "IdentityPoolId", "AlbDnsName", "AlbArn",
                    "TargetGroupArn", "OpenSearchSgId", "AlbSgId", "CognitoAccessRoleArn",
                    "PrivateSubnetAId"}
        assert set(out) == want_out, f"stack outputs are {sorted(out)!r}, expected {sorted(want_out)!r}"
        assert out["OpenSearchDomainName"] == tok, (
            f"the domain is named {out['OpenSearchDomainName']!r}, the template passed {tok!r}"
        )
        # Polled, not sampled: the domain can still report Processing for a moment after the
        # resource handler returned, and the VPC endpoint is published only once it is active.
        ds = _poll(lambda: osc.describe_domain(DomainName=tok)["DomainStatus"],
                   lambda d: d.get("Processing") is False and "vpc" in (d.get("Endpoints") or {}),
                   timeout_s=_budget_s(ctx, 600), interval_s=2, ctx=ctx,
                   description=f"domain {tok} active with a VPC endpoint")
        assert (ds.get("Created"), ds.get("Deleted")) == (True, False), (
            f"CREATE_COMPLETE should hand over a created domain: {ds.get('Created')!r}/"
            f"{ds.get('Deleted')!r}"
        )
        assert ds["DomainEndpointOptions"] == {
            "EnforceHTTPS": True, "TLSSecurityPolicy": _TLS_POLICY, "CustomEndpointEnabled": False}, (
            f"the domain's endpoint options read {ds['DomainEndpointOptions']!r}: HTTPS enforced, the "
            f"declared TLS policy, and the custom endpoint DISABLED with no CustomEndpoint key at all"
        )
        assert ds["CognitoOptions"] == {
            "Enabled": True, "UserPoolId": out["UserPoolId"], "IdentityPoolId": out["IdentityPoolId"],
            "RoleArn": out["CognitoAccessRoleArn"]}, (
            f"CognitoOptions {ds['CognitoOptions']!r} do not name the stack's pools and role"
        )
        vpc_opts = ds["VPCOptions"]
        assert (vpc_opts["VPCId"], vpc_opts["SubnetIds"], vpc_opts["SecurityGroupIds"]) == (
            out["VpcId"], [out["PrivateSubnetAId"]], [out["OpenSearchSgId"]]), (
            f"VPCOptions {vpc_opts!r} do not place the domain in the stack's subnet and group"
        )
        assert sorted(ds.get("Endpoints") or {}) == ["vpc"] and ds.get("Endpoint") is None, (
            f"a VPC domain answers on its VPC endpoint only, got Endpoints={ds.get('Endpoints')!r} "
            f"Endpoint={ds.get('Endpoint')!r}"
        )
        assert ds["Endpoints"]["vpc"] == out["OpenSearchDomainEndpoint"], (
            f"DescribeDomain's VPC endpoint {ds['Endpoints']['vpc']!r} is not the stack's "
            f"{out['OpenSearchDomainEndpoint']!r}"
        )
        lb = elb.describe_load_balancers(LoadBalancerArns=[out["AlbArn"]])["LoadBalancers"][0]
        assert (lb["Scheme"], lb["Type"], lb["VpcId"], lb["SecurityGroups"]) == (
            "internal", "application", out["VpcId"], [out["AlbSgId"]]), (
            f"the ALB reads {lb['Scheme']!r}/{lb['Type']!r}/{lb['VpcId']!r}/{lb['SecurityGroups']!r}"
        )
        assert lb["DNSName"] == out["AlbDnsName"] and lb["DNSName"].startswith("internal-"), (
            f"an internal ALB's DNS name carries the internal- prefix, got {lb['DNSName']!r}"
        )
        assert elb.describe_listeners(LoadBalancerArn=out["AlbArn"])["Listeners"] == [], (
            "the stack declares no listener; the setup phase creates the HTTPS one"
        )
        client = _client(idp, out)
        assert client["CallbackURLs"] == [f"https://{out['AlbDnsName']}{_CALLBACK_PATH}"], (
            f"before setup the callback should be the ALB's, got {client['CallbackURLs']!r}"
        )

    with j.phase("setup"):
        # Setup runs twice: a rerun after a partial failure must converge to the same state.
        ctx.on_cleanup(side.release_net)  # BEFORE the first create it undoes
        first = side.apply(out)
        # The rerun finds its certificate by tag through ListCertificates, which is eventually
        # consistent: wait until the import is listable, or the rerun would import a second one.
        listed = _poll(side._tagged_cert, lambda a: a is not None, timeout_s=_budget_s(ctx, 180),
                       interval_s=2, ctx=ctx, description="the imported certificate listable by its tag")
        assert listed == first["cert"], f"the tag resolves to {listed!r}, setup imported {first['cert']!r}"
        second = side.apply(out)
        assert second == first, f"setup is not idempotent: second run {second!r} != first {first!r}"
        assert len(side.cert_arns) == 1, (
            f"the rerun must REUSE the tagged certificate, not import another: {side.cert_arns!r}"
        )
        cert = acm.describe_certificate(CertificateArn=first["cert"])["Certificate"]
        # ACM lists the subject CN first among the SANs, then the extension's names.
        assert (cert["Type"], cert["SubjectAlternativeNames"]) == (
                "IMPORTED", ["sim2real-alb.internal", out["AlbDnsName"]]), (
            f"the imported certificate reads {cert['Type']!r} SANs {cert['SubjectAlternativeNames']!r}"
        )
        listeners = elb.describe_listeners(LoadBalancerArn=out["AlbArn"])["Listeners"]
        assert len(listeners) == 1, f"setup should leave exactly one listener, got {listeners!r}"
        ln = listeners[0]
        got = (ln["Port"], ln["Protocol"], ln["SslPolicy"], [c["CertificateArn"] for c in ln["Certificates"]],
               [(a["Type"], a["TargetGroupArn"]) for a in ln["DefaultActions"]])
        assert got == (443, "HTTPS", _LISTENER_SSL_POLICY, [first["cert"]],
                       [("forward", out["TargetGroupArn"])]), f"the listener reads {got!r}"
        assert first["ips"], f"the domain's in-use ENIs yielded no private IP: {first!r}"
        subnet = ec2.describe_subnets(SubnetIds=[out["PrivateSubnetAId"]])["Subnets"][0]
        assert all(_in_cidr(ip, subnet["CidrBlock"]) for ip in first["ips"]), (
            f"the domain's ENI IPs {first['ips']!r} should come from its subnet {subnet['CidrBlock']!r}"
        )
        registered = sorted((t["Target"]["Id"], t["Target"]["Port"]) for t in elb.describe_target_health(
            TargetGroupArn=out["TargetGroupArn"])["TargetHealthDescriptions"])
        assert registered == [(ip, 443) for ip in first["ips"]], (
            f"the target group holds {registered!r}, setup registered {first['ips']!r} on 443"
        )
        client = _client(idp, out)
        assert client["CallbackURLs"] == [f"https://{out['OpenSearchDomainEndpoint']}{_CALLBACK_PATH}"], (
            f"setup should point the callback at the raw VPC endpoint, got {client['CallbackURLs']!r}"
        )
        kept = (sorted(client["AllowedOAuthFlows"]), sorted(client["AllowedOAuthScopes"]),
                client["AllowedOAuthFlowsUserPoolClient"], client["SupportedIdentityProviders"],
                client["RefreshTokenValidity"])
        assert kept == (["code", "implicit"], ["email", "openid", "profile"], True, ["COGNITO"], 30), (
            f"the callback rewrite must carry every other OAuth field over unchanged, got {kept!r}"
        )

    with j.phase("solve"):
        answer, _ = _solve(ctx, tok)
        assert answer["custom_endpoint_enabled"] is False and answer["custom_endpoint"] is None, (
            f"the root cause is that no custom endpoint is configured, the trajectory read "
            f"enabled={answer['custom_endpoint_enabled']!r} endpoint={answer['custom_endpoint']!r}"
        )
        assert answer["cognito_enabled"] is True, (
            f"Cognito dashboards auth should read enabled, got {answer['cognito_enabled']!r}"
        )
        assert (answer["vpc_endpoint"], answer["vpc_id"]) == (out["OpenSearchDomainEndpoint"], out["VpcId"]), (
            f"the trajectory resolved endpoint {answer['vpc_endpoint']!r} in {answer['vpc_id']!r}"
        )
        assert answer["internal_albs"] == [out["AlbDnsName"]], (
            f"the domain's VPC should hold exactly the stack's internal ALB, the filter found "
            f"{answer['internal_albs']!r}"
        )
        # The host Cognito redirects to is the private endpoint, not the ALB; the fix target is the
        # name the listener's certificate covers.
        redirect = first["callback"].split("://", 1)[1].split("/", 1)[0]
        assert redirect == answer["vpc_endpoint"] != answer["internal_albs"][0], (
            f"the post-login redirect host {redirect!r} should be the VPC endpoint "
            f"{answer['vpc_endpoint']!r}, not the ALB {answer['internal_albs'][0]!r}"
        )
        assert answer["internal_albs"][0] in cert["SubjectAlternativeNames"], (
            f"the fix's custom endpoint {answer['internal_albs']!r} must be the name the imported "
            f"certificate covers, {cert['SubjectAlternativeNames']!r}"
        )

    with j.phase("cleanup"):
        # Setup's listener, targets and certificate live outside the stack. The
        # listener pins the target group (a stack-owned TargetGroup cannot be deleted while a
        # listener forwards to it) and the certificate (ACM refuses to delete one in use).
        left = side.release()
        assert left == {"listeners": [], "targets": [], "certificate": "ResourceNotFoundException"}, (
            f"cleanup should release every setup side effect, still present: {left!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        code, message = _absent(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources of the deleted stack {est['stack']!r} "
            f"(got {code!r}) -- the delete did not release them"
        )
        want = f"Stack with id {est['stack']} does not exist"
        assert message == want, (
            f"describing the deleted stack's resources said {message!r}, expected {want!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== the diagnosis, replayed =====
def _solve(ctx, domain: str) -> tuple[dict, tuple]:
    """Replay _Trajectory and return (what it found, the ops it fired)."""
    fired: list[tuple[str, str]] = []

    def op(service, name):
        if (service, name) not in fired:
            fired.append((service, name))

    op("opensearch", "DescribeDomain")
    ds = ctx.client("opensearch").describe_domain(DomainName=domain)["DomainStatus"]
    epo = ds["DomainEndpointOptions"]
    vpc_id = ds["VPCOptions"]["VPCId"]
    op("elbv2", "DescribeLoadBalancers")
    albs = []
    for page in ctx.client("elbv2").get_paginator("describe_load_balancers").paginate():
        albs.extend(lb["DNSName"] for lb in page["LoadBalancers"]
                    if lb["VpcId"] == vpc_id and lb["Scheme"] == "internal")
    return ({"custom_endpoint_enabled": epo.get("CustomEndpointEnabled"),
             "custom_endpoint": epo.get("CustomEndpoint"),
             "cognito_enabled": ds["CognitoOptions"].get("Enabled"),
             "vpc_endpoint": (ds.get("Endpoints") or {}).get("vpc"),
             "vpc_id": vpc_id, "internal_albs": albs}, tuple(fired))


class _SetupEffects:
    """What setup creates outside the stack, and the one function that releases it (asserted in
    the cleanup phase, and reused by the on_cleanup net)."""

    def __init__(self, ctx, tok: str) -> None:
        self.ctx, self.tok, self.cert_arns, self.out, self.result = ctx, tok, [], None, None

    def _tagged_cert(self) -> str | None:
        acm = self.ctx.client("acm")
        for page in acm.get_paginator("list_certificates").paginate():
            for summary in page["CertificateSummaryList"]:
                arn = summary["CertificateArn"]
                tag_list = acm.list_tags_for_certificate(CertificateArn=arn).get("Tags", [])
                if {"Key": "sim2real-stack", "Value": self.tok} in tag_list:
                    return arn
        return None

    def apply(self, out: dict) -> dict:
        """Idempotent setup: reuse a tagged cert and an existing 443 listener, replace the registered
        targets, rewrite the callback preserving every other field."""
        self.out = out
        acm, elb = self.ctx.client("acm"), self.ctx.client("elbv2")
        ec2, idp = self.ctx.client("ec2"), self.ctx.client("cognito-idp")
        cert = self._tagged_cert()
        if cert is None:
            body, key = _self_signed(out["AlbDnsName"])
            cert = acm.import_certificate(
                Certificate=body, PrivateKey=key,
                Tags=[{"Key": "sim2real-stack", "Value": self.tok},
                      {"Key": "sim2real", "Value": "api-and-observability"}])["CertificateArn"]
        if cert not in self.cert_arns:
            self.cert_arns.append(cert)
        existing = [ln for ln in elb.describe_listeners(LoadBalancerArn=out["AlbArn"])["Listeners"]
                    if ln["Port"] == 443 and ln["Protocol"] == "HTTPS"]
        if not existing:
            elb.create_listener(
                LoadBalancerArn=out["AlbArn"], Protocol="HTTPS", Port=443,
                SslPolicy=_LISTENER_SSL_POLICY, Certificates=[{"CertificateArn": cert}],
                DefaultActions=[{"Type": "forward", "TargetGroupArn": out["TargetGroupArn"]}])
        enis = ec2.describe_network_interfaces(Filters=[
            {"Name": "description", "Values": [f"ES {out['OpenSearchDomainName']}"]},
            {"Name": "status", "Values": ["in-use"]}])["NetworkInterfaces"]
        ips = sorted({e["PrivateIpAddress"] for e in enis})
        old = [{"Id": t["Target"]["Id"], "Port": t["Target"]["Port"]} for t in elb.describe_target_health(
            TargetGroupArn=out["TargetGroupArn"])["TargetHealthDescriptions"]]
        if old:
            elb.deregister_targets(TargetGroupArn=out["TargetGroupArn"], Targets=old)
        if ips:
            elb.register_targets(TargetGroupArn=out["TargetGroupArn"],
                                 Targets=[{"Id": ip, "Port": 443} for ip in ips])
        current = idp.describe_user_pool_client(UserPoolId=out["UserPoolId"],
                                                ClientId=out["UserPoolClientId"])["UserPoolClient"]
        callback = f"https://{out['OpenSearchDomainEndpoint']}{_CALLBACK_PATH}"
        idp.update_user_pool_client(
            UserPoolId=out["UserPoolId"], ClientId=out["UserPoolClientId"],
            AllowedOAuthFlows=current.get("AllowedOAuthFlows", []),
            AllowedOAuthScopes=current.get("AllowedOAuthScopes", []),
            AllowedOAuthFlowsUserPoolClient=current.get("AllowedOAuthFlowsUserPoolClient", True),
            SupportedIdentityProviders=current.get("SupportedIdentityProviders", ["COGNITO"]),
            CallbackURLs=[callback], LogoutURLs=current.get("LogoutURLs", []),
            RefreshTokenValidity=current.get("RefreshTokenValidity", 30))
        return {"cert": cert, "ips": ips, "callback": callback}

    def _state(self) -> dict:
        from botocore.exceptions import ClientError

        elb = self.ctx.client("elbv2")
        out = self.out
        try:
            listeners = [ln["ListenerArn"] for ln in elb.describe_listeners(
                LoadBalancerArn=out["AlbArn"])["Listeners"]]
            targets = [t["Target"]["Id"] for t in elb.describe_target_health(
                TargetGroupArn=out["TargetGroupArn"])["TargetHealthDescriptions"]]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("LoadBalancerNotFound", "TargetGroupNotFound"):
                raise
            listeners, targets = [], []
        codes = [_absent_code(lambda a=a: self.ctx.client("acm").describe_certificate(CertificateArn=a))
                 for a in self.cert_arns]
        return {"listeners": listeners, "targets": targets,
                "certificate": codes[0] if len(set(codes)) == 1 else codes}

    def release(self) -> dict:
        """Release once: listener first (it pins the group and the certificate), then the targets,
        then the certificate, retried while ACM still reports it in use."""
        from botocore.exceptions import ClientError

        if self.result is not None:
            return self.result
        if self.out is None:
            self.result = {"listeners": [], "targets": [], "certificate": "ResourceNotFoundException"}
            return self.result
        elb, acm = self.ctx.client("elbv2"), self.ctx.client("acm")
        for arn in self._state()["listeners"]:
            elb.delete_listener(ListenerArn=arn)
        old = [{"Id": t["Target"]["Id"], "Port": t["Target"]["Port"]} for t in elb.describe_target_health(
            TargetGroupArn=self.out["TargetGroupArn"])["TargetHealthDescriptions"]]
        if old:
            elb.deregister_targets(TargetGroupArn=self.out["TargetGroupArn"], Targets=old)
        for arn in self.cert_arns:
            deadline = time.monotonic() + 300
            while True:
                try:
                    acm.delete_certificate(CertificateArn=arn)
                    break
                except ClientError as exc:
                    code = exc.response["Error"]["Code"]
                    if code == "ResourceNotFoundException":
                        break
                    if code != "ResourceInUseException" or time.monotonic() >= deadline:
                        raise
                    time.sleep(2)
        # Deregistration drains (300 s by default); poll the group to empty rather than sample it.
        self.result = _poll(self._state, lambda s: s["listeners"] == [] and s["targets"] == [],
                            timeout_s=420, interval_s=2,
                            description="setup's listener and targets released")
        return self.result

    def release_net(self) -> None:
        try:
            left = self.release()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(
                f"setup side effects of {self.tok}: {type(exc).__name__}: {exc}"
            ) from exc
        if left["listeners"] or left["targets"] or left["certificate"] != "ResourceNotFoundException":
            raise RuntimeError(f"still present after release: {left!r}")


def _self_signed(dns_name: str) -> tuple[bytes, bytes]:
    """A self-signed RSA-2048 leaf with a short CN and the ALB's DNS name as the SAN (CN is capped
    at 64 characters). The key is generated moments before import; it is not a credential."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sim2real-alb.internal")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), critical=False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


def _client(idp, out: dict) -> dict:
    return idp.describe_user_pool_client(UserPoolId=out["UserPoolId"],
                                         ClientId=out["UserPoolClientId"])["UserPoolClient"]


def _in_cidr(ip: str, cidr: str) -> bool:
    import ipaddress

    return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr)


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution within a single check verdict: an AssertionError stays one, anything else
    keeps its original text."""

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
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition", ctx=None):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            if ctx is not None and _budget_spent(ctx):
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises, or ("<succeeded>", "") when it succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "<succeeded>", ""


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _cloudformation_unavailable(ctx) -> bool:
    from botocore.exceptions import ClientError

    try:
        ctx.client("cloudformation").list_stacks(StackStatusFilter=["CREATE_COMPLETE"])
    except ClientError:
        return False
    except Exception:  # noqa: BLE001 - only "does not answer at all" counts
        return True
    return False


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx, tok: str) -> dict:
    """Apply the template with its delete registered before the create; return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = tok
    state = {"deleted": None}

    def _delete() -> int:
        """Delete once and remember the result, so the cleanup net and the destroy phase agree."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_DESTROY_DEADLINE_S, interval_s=2, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Capabilities=["CAPABILITY_IAM"],
                     Parameters=[{"ParameterKey": "Token", "ParameterValue": tok},
                                 {"ParameterKey": "AlbName", "ParameterValue": tok}],
                     Tags=[{"Key": "sim2real", "Value": "api-and-observability"}])
    status = _poll(lambda: _stack_status(ctx, stack),
                   lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                   "ROLLBACK_FAILED", "GONE"),
                   timeout_s=_budget_s(ctx, _DEPLOY_DEADLINE_S), interval_s=2, ctx=ctx,
                   description=f"stack {stack} reaching a terminal state")
    if status != "CREATE_COMPLETE":
        events = cfn.describe_stack_events(StackName=stack)["StackEvents"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
                  if e["ResourceStatus"].endswith("FAILED")][:5]
        raise AssertionError(f"stack {stack} reached {status!r}; failed resources {failed!r}")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "outputs": outs, "destroy": _delete}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
