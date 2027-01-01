import hashlib
import json
from pathlib import Path
import unittest
import replacement_dns_catalog as dns
from test_enrollment_stage import target
from test_replacement_dns_catalog import review

ROOT=Path(__file__).resolve().parents[3]
CAT="ru188-domain-catalog-20270101-7faa32db"

class VersionedCatalog(unittest.TestCase):
    def test_verified_data_and_both_private_renderers(self):
        raw=(ROOT/"data"/(CAT+".json")).read_bytes()
        catalog=json.loads(raw,object_pairs_hook=dns.no_duplicates)
        provenance=json.loads((ROOT/"data"/(CAT+".provenance.json")).read_bytes(),object_pairs_hook=dns.no_duplicates)
        dns.shared.validate_catalog(catalog)
        self.assertEqual(dns.shared.canonical_json(catalog),raw)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),provenance["catalog_sha256"])
        self.assertEqual(provenance["catalog_sha256"],"7faa32db79ab879a1dff45e647fa4657d91937b5d9eeefce53a3dee7b3367cc7")
        policy=dns.shared.personal_rules(catalog)
        digest=hashlib.sha256(dns.shared.canonical_json(policy)).hexdigest()
        self.assertEqual(digest,provenance["source_policy_sha256"])
        self.assertEqual(digest,provenance["canonical_policy_sha256"])
        self.assertEqual((len(catalog["exact"]),len(catalog["families"]),len(policy)),(885,76,961))
        self.assertEqual(provenance["github_run_id"],"53119263262")
        self.assertFalse(provenance["production_write"])
        for region in ("fi","de"):
            t=target(region)
            files,manifest=dns.render(t,review(t,catalog),catalog)
            self.assertIn(b"bind 127.0.0.1",files["Corefile"])
            self.assertIn(b"listen 127.0.0.1:14443;",files["nginx.conf"])
            self.assertFalse(manifest["public_activation"])
            self.assertFalse(manifest["customer_publication"])
