"""e2e-managed-ad-with-ldaps-and-resets-lifecycle."""

from __future__ import annotations

import contextlib
import datetime
import ipaddress
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-managed-ad-with-ldaps-and-resets-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: cloudformation is the deploy/destroy front-end, not under test.
SERVICES = ["ds", "ec2"]

PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ldaps-directory-network" / "template.json"

#: Not a secret: the throwaway admin password of a directory this check deletes again.
_PASSWORD = "Sim2Real-Test-Passw0rd!"
#: Managed Microsoft AD provisioning takes 20-45 minutes.
_ACTIVE_DEADLINE_S = 3600
#: RegisterCertificate -> Registered, EnableLDAPS -> Enabled, DisableLDAPS -> Disabled.
_SETTLE_DEADLINE_S = 900
#: DeleteDirectory of an Active directory until DescribeDirectories stops serving it.
_DIRECTORY_GONE_DEADLINE_S = 1200
#: The directory's ENIs and controllers security group leaving the VPC after the delete.
_NETWORK_RELEASE_DEADLINE_S = 600
#: CloudFormation create / delete of the three-subnet VPC.
_STACK_DEADLINE_S = 600


class _Trajectory:
    """The solve's AWS calls, as SDK operations, in order; run() asserts ``fired == OPS``.

    The deploy phase's stack supplies the VPC id, so the call sequence starts at the subnet derivation.
    """

    OPS = (
        ("ec2", "DescribeSubnets"),
        ("ds", "CreateMicrosoftAD"),
        ("ds", "DescribeDirectories"),
        ("ds", "RegisterCertificate"),
        ("ds", "ListCertificates"),
        ("ds", "EnableLDAPS"),
    )

    #: The equivalent CLI calls, for reference only; nothing executes them.
    UPSTREAM_ARGV = (
        "aws ec2 describe-vpcs --filters Name=isDefault,Values=true --query Vpcs[0].VpcId",
        "aws ec2 describe-subnets --filters Name=vpc-id,Values=$VPC_ID "
        "--query Subnets[0].[AvailabilityZone,SubnetId]",
        "aws ec2 describe-subnets --filters Name=vpc-id,Values=$VPC_ID "
        "--query \"Subnets[?AvailabilityZone!='$AZ1'] | [0].SubnetId\"",
        "aws ds create-microsoft-ad --name $DOMAIN --short-name $SHORT --password $PASSWORD "
        "--description ... --edition Standard --vpc-settings VpcId=$VPC_ID,SubnetIds=$SUB1,$SUB2",
        "aws ds describe-directories --directory-ids $DIRECTORY_ID "
        "--query DirectoryDescriptions[0].Stage   # until Active",
        "openssl req -new -x509 -days 3650 ...   # self-signed CA, local",
        "aws ds register-certificate --directory-id $DIRECTORY_ID "
        "--certificate-data file:///tmp/ca-cert.pem --type ClientLDAPS",
        "aws ds list-certificates --directory-id $DIRECTORY_ID "
        "--query \"CertificatesInfo[?Type=='ClientLDAPS'] | [0].State\"   # until Registered",
        "aws ds enable-ldaps --directory-id $DIRECTORY_ID --type Client",
    )


@tags("axis:happy-path", "concern:e2e", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A Managed Microsoft AD on two derived subnets in different AZs reaches Active with client
    LDAPS Enabled on a registered CA certificate; disabling LDAPS and deregistering it are observed,
    and deleting the directory removes its ENIs and security group from the VPC."""
    ds = ctx.client("ds")
    ec2 = ctx.client("ec2")
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        subnets = ec2.describe_subnets(SubnetIds=est["subnets"])["Subnets"]
        assert {s["VpcId"] for s in subnets} == {est["vpc"]}, (
            f"the stack's subnets should all be in {est['vpc']}: {[(s['SubnetId'], s['VpcId']) for s in subnets]}"
        )
        assert len({s["AvailabilityZone"] for s in subnets}) == 3, (
            f"the three subnets should span three AZs: {[s['AvailabilityZone'] for s in subnets]}"
        )

    with j.phase("solve"):
        state: dict = {"directory": None}
        ctx.on_cleanup(lambda: _drop_directory_net(ctx, state))  # net for phase 4, BEFORE the create
        domain = f"{ctx.unique_name('sim2realldaps')}.test"
        short = "S2R" + ctx.unique_name("")[:8].upper()
        out, fired = _solve(ctx, est["vpc"], domain, short, state)
        # The fixed operation sequence was sufficient and nothing outside it was needed.
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        # The derivation the solve owes: two subnets of the VPC, in different AZs.
        by_id = {s["SubnetId"]: s for s in subnets}
        assert set(out["subnets"]) <= set(by_id) and len(set(out["subnets"])) == 2, out["subnets"]
        assert by_id[out["subnets"][0]]["AvailabilityZone"] != by_id[out["subnets"][1]]["AvailabilityZone"], (
            f"the derived subnets share an AZ: {[(x, by_id[x]['AvailabilityZone']) for x in out['subnets']]}"
        )

        # Re-read independently of the solve's own polls.
        d = _describe(ds, out["directory"])
        assert d["Stage"] == "Active", f"directory {out['directory']} is {d['Stage']!r}, not Active"
        assert (d["Name"], d["ShortName"], d["Edition"], d["Type"]) == (
            domain, short, "Standard", "MicrosoftAD"), (d["Name"], d["ShortName"], d["Edition"], d["Type"])
        assert sorted(d["VpcSettings"]["SubnetIds"]) == sorted(out["subnets"]), d["VpcSettings"]
        dns = [ipaddress.ip_address(a) for a in d.get("DnsIpAddrs", [])]
        cidrs = [ipaddress.ip_network(by_id[x]["CidrBlock"]) for x in out["subnets"]]
        assert len(dns) == 2 and all(any(ip in c for c in cidrs) for ip in dns), (
            f"an Active directory serves DNS addresses {dns} that should sit in {cidrs}"
        )
        info = _poll(lambda: ds.describe_ldaps_settings(DirectoryId=out["directory"])["LDAPSSettingsInfo"],
                     lambda s: bool(s) and s[0].get("LDAPSStatus") not in ("Enabling",),
                     ctx=ctx, timeout_s=_budget_s(ctx, _SETTLE_DEADLINE_S), interval_s=2.0, description="LDAPS settles")
        assert [s.get("LDAPSStatus") for s in info] == ["Enabled"], (
            f"LDAPS should be Enabled after the trajectory, DescribeLDAPSSettings says {info!r}"
        )
        certs = ds.list_certificates(DirectoryId=out["directory"])["CertificatesInfo"]
        assert [(c["CertificateId"], c["Type"], c["State"]) for c in certs] == [
            (out["certificate"], "ClientLDAPS", "Registered")], f"ListCertificates serves {certs!r}"

    with j.phase("cleanup"):
        # The reversal of what solve did, each observed. Cosmetic for destroy (DeleteDirectory
        # takes a directory with LDAPS on), graded because the restore must be visible.
        ds.disable_ldaps(DirectoryId=out["directory"], Type="Client")
        info = _poll(lambda: ds.describe_ldaps_settings(DirectoryId=out["directory"])["LDAPSSettingsInfo"],
                     lambda s: not s or s[0].get("LDAPSStatus") not in ("Enabled", "Disabling"),
                     ctx=ctx, timeout_s=_budget_s(ctx, _SETTLE_DEADLINE_S), interval_s=2.0, description="LDAPS disables")
        assert [s.get("LDAPSStatus") for s in info] == ["Disabled"], (
            f"after DisableLDAPS the settings read {info!r}"
        )
        ds.deregister_certificate(DirectoryId=out["directory"], CertificateId=out["certificate"])
        left = _poll(lambda: _certificate_code(ds, out["directory"], out["certificate"]),
                     lambda c: c == "CertificateDoesNotExistException",
                     ctx=ctx, timeout_s=_budget_s(ctx, _SETTLE_DEADLINE_S), interval_s=2.0,
                     description="the certificate is deregistered")
        assert left == "CertificateDoesNotExistException", left
        assert ds.list_certificates(DirectoryId=out["directory"])["CertificatesInfo"] == [], (
            "ListCertificates still serves a certificate after DeregisterCertificate"
        )

    with j.phase("destroy"):
        assert _drop_directory(ctx, state) == 0, f"directory {out['directory']} was not deleted"
        code, message, rid = _absent_error(lambda: ds.delete_directory(DirectoryId=out["directory"]))
        want = ("EntityDoesNotExistException",
                f"Directory: '{out['directory']}' does not exist. : RequestId: {rid}")
        assert (code, message) == want, (
            f"a second DeleteDirectory should be refused {want!r}, got {(code, message)!r}"
        )
        footprint = _poll(lambda: _directory_footprint(ec2, est["vpc"], out["directory"]),
                          lambda f: f == ([], []), ctx=ctx, timeout_s=_budget_s(ctx, _NETWORK_RELEASE_DEADLINE_S),
                          interval_s=2.0, description="the directory's ENIs and security group leave")
        assert footprint == ([], []), footprint
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        code, message, _rid = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert (code, message) == want, (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {(code, message)!r}, expected {want!r})"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


def _solve(ctx, vpc_id: str, domain: str, short: str, state: dict) -> tuple[dict, tuple]:
    """Run the solve; return (what it made, the ops it fired) for run() to grade.

    The subnets are derived live (the first, then the first in another AZ), so misreported AZs
    fail here, not later.
    """
    ds = ctx.client("ds")
    ec2 = ctx.client("ec2")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("ec2", "DescribeSubnets")
    subs = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["Subnets"]
    assert len(subs) >= 2, f"DescribeSubnets on {vpc_id} returned {len(subs)} subnets"
    first = subs[0]
    second = next((s for s in subs if s["AvailabilityZone"] != first["AvailabilityZone"]), None)
    assert second is not None, f"no subnet outside {first['AvailabilityZone']}: {subs}"

    op("ds", "CreateMicrosoftAD")
    directory_id = _create(ds, domain, short, vpc_id, first, second, subs, state)

    op("ds", "DescribeDirectories")
    d = _poll(lambda: _describe(ds, directory_id), lambda x: x["Stage"] not in ("Requested", "Creating"),
              ctx=ctx, timeout_s=_budget_s(ctx, _ACTIVE_DEADLINE_S), interval_s=2.0, description=f"{directory_id} leaves Creating")
    assert d["Stage"] == "Active", f"directory {directory_id} ended {d['Stage']!r}: {d.get('StageReason')}"

    op("ds", "RegisterCertificate")
    cert_id = ds.register_certificate(DirectoryId=directory_id, CertificateData=_ca_pem(f"{domain} CA"),
                                      Type="ClientLDAPS")["CertificateId"]

    op("ds", "ListCertificates")
    _poll(lambda: [c["State"] for c in ds.list_certificates(DirectoryId=directory_id)["CertificatesInfo"]
                   if c["Type"] == "ClientLDAPS"],
          lambda s: bool(s) and s[0] not in ("Registering",),
          ctx=ctx, timeout_s=_budget_s(ctx, _SETTLE_DEADLINE_S), interval_s=2.0, description="the certificate settles")

    op("ds", "EnableLDAPS")
    ds.enable_ldaps(DirectoryId=directory_id, Type="Client")
    return {"directory": directory_id, "certificate": cert_id,
            "subnets": [state["pair"][0]["SubnetId"], state["pair"][1]["SubnetId"]]}, tuple(fired)


def _create(ds, domain, short, vpc_id, first, second, subs, state) -> str:
    """CreateMicrosoftAD; retried on another AZ pair only for a capacity-constrained AZ refusal."""
    from botocore.exceptions import ClientError

    pairs = [(first, second)] + [(a, b) for a in subs for b in subs
                                 if a["AvailabilityZone"] < b["AvailabilityZone"]
                                 and {a["SubnetId"], b["SubnetId"]} != {first["SubnetId"], second["SubnetId"]}]
    last = None
    for a, b in pairs:
        try:
            directory_id = ds.create_microsoft_ad(
                Name=domain, ShortName=short, Password=_PASSWORD, Edition="Standard",
                Description="Managed Microsoft AD with LDAPS",
                VpcSettings={"VpcId": vpc_id, "SubnetIds": [a["SubnetId"], b["SubnetId"]]})["DirectoryId"]
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if "Availability Zone" not in msg or "capacity" not in msg:
                raise
            last = exc
            continue
        state["directory"], state["pair"] = directory_id, (a, b)
        return directory_id
    raise AssertionError(f"no AZ pair accepted the directory: {last}")


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Labels each failure with its lifecycle step, since a check reports one verdict."""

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
            raise _PhaseError(f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log), flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} (stopped in {self.cur!r})",
                  flush=True)


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition", ctx=None):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"{description}: the run budget ended first; not graded")
    raise AssertionError(f"{description} not met within {timeout_s}s; last observed {last!r}")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it SUCCEEDS -- for asserting an absence."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _absent_error(fn) -> tuple[str, str, str]:
    """(code, message, request id) fn() raises, or ("<succeeded>", "", "") when it SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""),
                exc.response["ResponseMetadata"].get("RequestId", ""))
    return "<succeeded>", "", ""


def _describe(ds, directory_id: str) -> dict:
    found = ds.describe_directories(DirectoryIds=[directory_id])["DirectoryDescriptions"]
    assert len(found) == 1, f"DescribeDirectories({directory_id}) returned {len(found)} records"
    return found[0]


def _still_listed(ds, directory_id: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        return bool(ds.describe_directories(DirectoryIds=[directory_id])["DirectoryDescriptions"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityDoesNotExistException":
            return False
        raise


def _certificate_code(ds, directory_id: str, cert_id: str) -> str:
    """The code DescribeCertificate raises, or "<succeeded>" while it serves the certificate."""
    return _absent_code(lambda: ds.describe_certificate(DirectoryId=directory_id, CertificateId=cert_id))


def _directory_footprint(ec2, vpc_id: str, directory_id: str) -> tuple[list, list]:
    flt = [{"Name": "vpc-id", "Values": [vpc_id]}]
    enis = [i["NetworkInterfaceId"] for i in ec2.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
            if directory_id in i.get("Description", "")]
    groups = [g["GroupId"] for g in ec2.describe_security_groups(Filters=flt)["SecurityGroups"]
              if directory_id in g["GroupName"]]
    return enis, groups


def _drop_directory(ctx, state: dict) -> int:
    """Delete the directory and wait until it is no longer listed. Idempotent-once by STATE."""
    from botocore.exceptions import ClientError

    if state.get("dropped") is not None:
        return state["dropped"]
    directory_id = state.get("directory")
    if directory_id is None:
        state["dropped"] = 0
        return 0
    ds = ctx.client("ds")
    try:
        ds.delete_directory(DirectoryId=directory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityDoesNotExistException":
            raise
    deadline = time.monotonic() + _DIRECTORY_GONE_DEADLINE_S
    while time.monotonic() < deadline:
        if not _still_listed(ds, directory_id):
            state["dropped"] = 0
            return 0
        time.sleep(2)
    state["dropped"] = 1
    return 1


def _drop_directory_net(ctx, state: dict) -> None:
    """The on_cleanup form of _drop_directory: a failure or a leftover directory raises."""
    try:
        rc = _drop_directory(ctx, state)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("EntityDoesNotExistException",):
            raise RuntimeError(
                f"directory {state.get('directory')} delete raised {type(exc).__name__}: {exc}"
            ) from exc
        return
    if rc != 0:
        raise RuntimeError(f"directory {state.get('directory')} still listed after delete")


def _ca_pem(cn: str) -> str:
    """A self-signed CA certificate valid for ten years."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _deploy_estate(ctx) -> dict:
    """Apply the network template; the delete is registered BEFORE the create."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-ds-ldaps-")
    state = {"deleted": None}

    def _delete() -> int:
        if state["deleted"] is not None:
            return state["deleted"]
        if state.get("vpc"):
            # A deleted directory releases its ENIs asynchronously; a VPC still holding one would
            # DELETE_FAILED. Bounded: past the window the delete is attempted anyway.
            ec2 = ctx.client("ec2")
            flt = [{"Name": "vpc-id", "Values": [state["vpc"]]}]
            with contextlib.suppress(AssertionError):
                _poll(lambda: ec2.describe_network_interfaces(Filters=flt)["NetworkInterfaces"],
                      lambda e: not e, timeout_s=_NETWORK_RELEASE_DEADLINE_S, interval_s=2.0,
                      description="the VPC holds no ENI")
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=2.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001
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

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Parameters=[{"ParameterKey": "NameTag", "ParameterValue": stack}])
    status = _poll(lambda: _stack_status(ctx, stack),
                   lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                   "ROLLBACK_FAILED", "GONE"),
                   ctx=ctx, timeout_s=_budget_s(ctx, _STACK_DEADLINE_S), interval_s=2.0, description=f"stack {stack} settles")
    assert status == "CREATE_COMPLETE", f"stack {stack} reached {status!r}, not CREATE_COMPLETE"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    state["vpc"] = outs.get("VpcId", "")
    return {"stack": stack, "vpc": outs.get("VpcId", ""),
            "subnets": [x for x in outs.get("SubnetIds", "").split(",") if x], "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
