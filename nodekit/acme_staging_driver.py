"""Adapter for an already registered, trusted python-acme ClientV2.

The installed dependency and staging account provisioning are separate
deployment concerns. No CLI, no production CA, no key transport.
"""
from datetime import datetime, timezone
from urllib.parse import urlsplit

from acme_issuance import CAError, STAGING, PRODUCTION
from tls_stage import MIN_REMAINING_SECONDS

HOST = "acme-staging-v02.api.letsencrypt.org"


def staging_url(url):
    return checked_url(url, STAGING)


def checked_url(url, directory):
    if directory not in (STAGING, PRODUCTION):
        raise CAError("Unapproved ACME origin")
    host = urlsplit(directory).netloc
    if not isinstance(url, str) or not 1 <= len(url) <= 2048:
        raise CAError("Invalid ACME resource URL")
    parts = urlsplit(url)
    if (parts.scheme != "https" or parts.netloc != host or not parts.path.startswith("/")
            or parts.query or parts.fragment):
        raise CAError("Unexpected ACME resource origin")
    return url


def validate_csr(csr_pem, host):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    csr = x509.load_pem_x509_csr(csr_pem)
    names = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if (not csr.is_signature_valid or len(names) != 2 or
            set(names.get_values_for_type(x509.DNSName)) != {host, "*." + host} or
            any(attr.value not in (host, "*." + host)
                for attr in csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME))):
        raise ValueError("CSR must be signed and contain exactly the approved names")
    return csr


def validate_staging_certificate(csr_pem, pem, host):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    if not isinstance(pem, bytes) or not 1 <= len(pem) <= 50000:
        raise ValueError("Invalid staging certificate PEM")
    csr = validate_csr(csr_pem, host)
    leaf = x509.load_pem_x509_certificate(pem)
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if len(names) != 2 or set(names.get_values_for_type(x509.DNSName)) != {host, "*." + host}:
        raise ValueError("Certificate SAN differs from approved names")
    def spki(key):
        return key.public_bytes(serialization.Encoding.DER,
                                serialization.PublicFormat.SubjectPublicKeyInfo)
    if spki(leaf.public_key()) != spki(csr.public_key()):
        raise ValueError("Certificate key differs from CSR")
    now = datetime.now(timezone.utc)
    start = getattr(leaf, "not_valid_before_utc", None)
    end = getattr(leaf, "not_valid_after_utc", None)
    if start is None:
        start = leaf.not_valid_before.replace(tzinfo=timezone.utc)
        end = leaf.not_valid_after.replace(tzinfo=timezone.utc)
    if start > now or (end - now).total_seconds() < MIN_REMAINING_SECONDS:
        raise ValueError("Staging certificate validity insufficient")
    # Staging roots are NOT system trusted. This is candidate validation,
    # never production trust or permission to install.


class StagingDriver:
    directory_url = STAGING

    def url(self, url):
        return checked_url(url, self.directory_url)

    def __init__(self, client):
        from acme import messages, challenges, errors
        self.client = client
        self.messages = messages
        self.challenges = challenges
        self.errors = errors
        for key in ("newNonce", "newAccount", "newOrder"):
            self.url(client.directory[key])
        self.account_id = self.url(client.net.account.uri)

    def call(self, operation, *args):
        import requests
        try:
            return operation(*args)
        except (self.errors.Error, requests.RequestException, OSError) as exc:
            raise CAError("ACME operation not confirmed") from None

    def get(self, url):
        # ACME POST-as-GET is the protocol read method; no mutation intended.
        # python-acme exposes this as an internal method; pin and test the
        # distro library version before connecting a real account.
        return self.call(self.client._post_as_get, self.url(url))

    def load(self, ref):
        raw = self.get(ref).json()
        if not isinstance(raw, dict):
            raise CAError("Invalid order response")
        self.url(raw.get("finalize"))
        refs = raw.get("authorizations")
        if not isinstance(refs, list) or len(refs) != 2 or len(set(refs)) != 2:
            raise CAError("Unexpected authorization count")
        auths = []
        for url in refs:
            auth = self.get(url).json()
            if not isinstance(auth, dict):
                raise CAError("Invalid authorization")
            auths.append(auth)
        return raw, auths

    def normalize(self, ref, raw, auths):
        names = []
        for identifier in raw.get("identifiers", []):
            if identifier.get("type") != "dns":
                raise CAError("Unexpected identifier type")
            names.append(identifier["value"])
        rows = []
        for auth in auths:
            identifier = auth["identifier"]
            if identifier.get("type") != "dns" or type(auth.get("wildcard", False)) is not bool:
                raise CAError("Unexpected authorization identifier")
            name = ("*." if auth.get("wildcard", False) else "") + identifier["value"]
            status = auth["status"]
            digest = None
            if status == "pending":
                matches = [ch for ch in auth.get("challenges", []) if ch.get("type") == "dns-01"]
                if len(matches) != 1:
                    raise CAError("Expected one DNS challenge")
                raw_ch = matches[0]
                self.url(raw_ch["url"])
                ch = self.messages.ChallengeBody.from_json(raw_ch)
                _, digest = ch.chall.response_and_validation(self.client.net.key)
                status = raw_ch["status"]
                # A valid challenge may precede valid authorization; do
                # not finalize until authorization itself is valid.
                if status == "valid":
                    status = "processing"
            elif status in ("expired", "deactivated", "revoked"):
                status = "invalid"
            rows.append({"name": name, "status": status, "digest": digest})
        return {"ref": ref, "status": raw["status"], "identifiers": names, "challenges": rows}

    def create(self, csr):
        order = self.call(self.client.new_order, csr)
        return self.read(self.url(order.uri))

    def read(self, ref):
        raw, auths = self.load(ref)
        return self.normalize(ref, raw, auths)

    def answer(self, ref, name, digest):
        raw, auths = self.load(ref)
        view = self.normalize(ref, raw, auths)
        for auth, row in zip(auths, view["challenges"]):
            if row["name"] != name:
                continue
            if row["status"] in ("valid", "processing"):
                return
            if row["status"] != "pending" or row["digest"] != digest or raw["status"] != "pending":
                raise CAError("Challenge changed before submission")
            raw_ch = next(ch for ch in auth["challenges"] if ch["type"] == "dns-01")
            self.url(raw_ch["url"])
            ch = self.messages.ChallengeBody.from_json(raw_ch)
            response, confirmed_digest = ch.chall.response_and_validation(self.client.net.key)
            if confirmed_digest != digest:
                raise CAError("Challenge digest changed")
            self.call(self.client.answer_challenge, ch, response)
            return
        raise CAError("Missing challenge")

    def finalize(self, ref, csr):
        raw, auths = self.load(ref)
        if raw["status"] != "ready" or any(a["status"] != "valid" for a in auths):
            raise CAError("Order is not ready to finalize")
        order = self.messages.OrderResource(body=self.messages.Order.from_json(raw),
                                            uri=ref, csr_pem=csr)
        self.call(self.client.begin_finalization, order)

    def certificate(self, ref):
        raw, _ = self.load(ref)
        if raw["status"] != "valid":
            raise CAError("Order not valid")
        return self.get(raw.get("certificate")).content


class ProductionDriver(StagingDriver):
    directory_url = PRODUCTION
