import base64
import csv
import gzip
import io
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest
import unittest.mock
import urllib.error
import urllib.parse
from xml.etree import ElementTree

from scripts import build_site
from scripts import enrichment
from scripts import site_exports
from scripts import supply_chain_checks as checks
from scripts import supply_chain_scan as scan

ROOT = pathlib.Path(__file__).resolve().parent.parent


UNUSED_README = """# List

## Secrets Detection

- [gitleaks](https://github.com/gitleaks/gitleaks) - Detect secrets. ![Active](x) ![Stars](y)

### Container Security › Image Scanning

- [trivy](https://github.com/aquasecurity/trivy) - Scan images. ![Active](x)
- [gitleaks again](https://github.com/gitleaks/gitleaks) - Duplicate entry. ![Active](x)

## Legacy and Reference Tools

- [old](https://github.com/example/old) - Archived. ![Archived](x)
"""


def component(name, version, ecosystem="golang", licenses=None):
    return {"name": name, "version": version, "purl": f"pkg:{ecosystem}/{name}@{version}",
            "ecosystem": ecosystem, "licenses": licenses or [], "location": "go.mod"}


def finding(identifier, package, severity="High"):
    return {"id": identifier, "aliases": [], "severity": severity, "package": package, "version": "1",
            "ecosystem": "golang", "fixed_in": ["2"], "fix_state": "fixed", "url": "", "location": "go.mod"}


def sbomlyze_diff(previous_sha, current_sha, version_changes=(), added=(), removed=(), **extra):
    """A recorded sbomlyze comparison, as `sbomlyze_diff()` stores it (the matching itself is sbomlyze's)."""
    def change(name, before, after, direction="upgrade", level="major", ecosystem="golang", location="go.mod"):
        return {"name": name, "ecosystem": ecosystem, "location": location, "from": before, "to": after,
                "direction": direction, "level": level}

    def package(name, version, location="go.mod"):
        return {"name": name, "ecosystem": "golang", "version": version, "location": location, "locations": [location]}

    occurrences = {"added": [package(*item) for item in added], "removed": [package(*item) for item in removed],
                   "version_changes": [change(*item) for item in version_changes], "integrity_changes": [],
                   "metadata_changes": [], "license_changes": [], "moved": [], "version_set_changes": [],
                   "file_changes": [], "files_added": [], "files_removed": [], "owned_file_drift": [],
                   "source_change": None, "digest_coverage": {"same_version_pairs": 0, "comparable": 0}}
    occurrences.update(extra)
    return {"added": len(added), "removed": len(removed), "changed": len(version_changes), "drift": {}, "findings": [],
            "previous_sbom_sha256": previous_sha, "sbom_sha256": current_sha, "baseline": {},
            "contract": "sbomlyze-diff-0.7", "occurrences": occurrences}


class SupplyChainScanTest(unittest.TestCase):
    def test_targets_come_from_active_tool_files(self):
        root = pathlib.Path(__file__).resolve().parent.parent
        entries = scan.active_catalog(root / "tools")
        repositories = {item["repository"] for item in entries}

        self.assertIn("gitleaks/gitleaks", repositories)
        self.assertTrue(all(item["category"] and item["description"] for item in entries))
        self.assertEqual(len(repositories), len(entries))

    def test_only_manifests_outside_test_and_fixture_directories_are_fetched(self):
        self.assertTrue(scan.wanted_path("go.mod"))
        self.assertTrue(scan.wanted_path("web/package-lock.json"))
        self.assertTrue(scan.wanted_path("requirements-dev.txt"))
        self.assertTrue(scan.wanted_path(".github/workflows/ci.yml"))
        self.assertFalse(scan.wanted_path("pkg/testdata/go.mod"))
        self.assertFalse(scan.wanted_path("integration/fixtures/package-lock.json"))
        self.assertFalse(scan.wanted_path("examples/app/requirements.txt"))
        self.assertFalse(scan.wanted_path("main.go"))
        for path in ("java/ql/integration-tests/app/pom.xml", "syft/test-fixtures/go.mod", "functional-tests/Cargo.toml",
                     "pkg/gotestdata/go.mod", "server-mock/package.json", "ql/test/query-tests/.github/actions/a/action.yml"):
            self.assertFalse(scan.wanted_path(path), path)
        for path in ("latest/package.json", "attestation/go.mod", ".github/actions/build/action.yml", "contest/pyproject.toml"):
            self.assertTrue(scan.wanted_path(path), path)

    def test_duplicate_declarations_merge_independent_of_order(self):
        def entry(location, licenses):
            return {"type": "library", "name": "ms", "version": "2.1.3", "purl": "pkg:npm/ms@2.1.3",
                    "licenses": [{"license": {"id": item}} for item in licenses],
                    "properties": [{"name": "syft:location:0:path", "value": location}]}

        first = scan.normalize_sbom({"components": [entry("/b/package-lock.json", ["MIT"]), entry("/a/package-lock.json", [])]})
        second = scan.normalize_sbom({"components": [entry("/a/package-lock.json", []), entry("/b/package-lock.json", ["MIT"])]})

        self.assertEqual(first, second)
        self.assertEqual((first[0]["licenses"], first[0]["location"]), (["MIT"], "a/package-lock.json"))

    def test_grype_matches_are_normalized_and_deduplicated(self):
        match = {
            "vulnerability": {"id": "GHSA-1", "severity": "High", "fix": {"versions": ["1.2"], "state": "fixed"},
                              "dataSource": "https://example.invalid"},
            "relatedVulnerabilities": [{"id": "CVE-1"}, {"id": "GHSA-1"}],
            "artifact": {"name": "x/crypto", "version": "1.0", "purl": "pkg:golang/x/crypto@1.0",
                         "locations": [{"path": "/go.mod"}]},
        }

        findings = scan.normalize_grype({"matches": [match, match]})

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["aliases"], ["CVE-1"])
        self.assertEqual((findings[0]["fixed_in"], findings[0]["location"]), (["1.2"], "go.mod"))

    def test_a_match_in_several_lockfiles_keeps_every_location_in_any_order(self):
        def match(path, related):
            return {"vulnerability": {"id": "GHSA-1", "severity": "High"},
                    "relatedVulnerabilities": [{"id": related}],
                    "artifact": {"name": "go-jose/v3", "version": "3.0.5", "purl": "pkg:golang/go-jose/v3@3.0.5",
                                 "locations": [{"path": path}]}}
        matches = [match("/command/client/go.mod", "CVE-1"), match("/go.mod", "CVE-2"), match("/api/go.mod", "CVE-1")]

        forward = scan.normalize_grype({"matches": matches})
        backward = scan.normalize_grype({"matches": matches[::-1]})

        self.assertEqual(forward, backward)
        self.assertEqual(len(forward), 1)
        self.assertEqual(forward[0]["locations"], ["api/go.mod", "command/client/go.mod", "go.mod"])
        self.assertEqual((forward[0]["location"], forward[0]["aliases"]), ("api/go.mod", ["CVE-1", "CVE-2"]))

    def test_matches_without_an_installed_registry_version_are_excluded_and_counted(self):
        def match(identifier, name, version, purl_type):
            return {"vulnerability": {"id": identifier, "severity": "Critical"},
                    "artifact": {"name": name, "version": version, "purl": f"pkg:{purl_type}/{name}@{version}",
                                 "locations": [{"path": "/x"}]}}

        excluded = {}
        findings = scan.normalize_grype({"matches": [
            match("GHSA-a", "actions/download-artifact", "v4", "github"),
            match("GHSA-a", "actions/download-artifact", "v4", "github"),
            match("GHSA-b", "pypa/gh-action-pypi-publish", "release/v1", "github"),
            match("GHSA-c", "tj-actions/changed-files", "v44.5.2", "github"),
            match("GHSA-d", "tree-sitter-r", "file:src/tree-sitter-r", "npm"),
            match("GHSA-e", "cloudsplaining", "0.4.8", "npm"),
            match("GHSA-f", "lodash", "4.17.20", "npm"),
        ]}, {"cloudsplaining"}, excluded)

        self.assertEqual(sorted(item["id"] for item in findings), ["GHSA-c", "GHSA-f"])
        self.assertEqual(excluded, {"action reference to a moving tag or branch": 2, "package defined in the repository itself": 2})

    def test_shrinkwrap_is_read_as_a_lockfile_and_local_package_names_are_collected(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        source = pathlib.Path(temporary.name)
        (source / "a").mkdir()
        (source / "npm-shrinkwrap.json").write_text("{}")
        (source / "a" / "npm-shrinkwrap.json").write_text("{}")
        (source / "a" / "package-lock.json").write_text("{}")
        (source / "package.json").write_text(json.dumps({"name": "snyk", "version": "1.0.0-monorepo"}))
        (source / "a" / "package.json").write_text("not json")

        self.assertEqual(scan.lockfile_aliases(source), {"package-lock.json": "npm-shrinkwrap.json"})
        self.assertTrue((source / "package-lock.json").is_file())
        self.assertEqual(scan.local_npm_packages(source), {"snyk"})

    def test_changes_classify_upgrades_additions_removals_and_advisories(self):
        previous = {"ref": "v1", "components": [component("a", "1"), component("b", "1"), component("c", "1"),
                                                  component("d", "1"), component("d", "2")],
                    "vulnerabilities": [finding("OLD", "a")]}
        current = {"ref": "v2", "components": [component("a", "2"), component("c", "1"), component("e", "1"),
                                                 component("d", "1")],
                   "vulnerabilities": [finding("NEW", "e", "Critical")]}
        previous["sbom_sha256"] = "s1"
        current["sbomlyze_diff"] = sbomlyze_diff("s1", "s2", [("a", "1", "2"), ("x", "2", "1", "downgrade", "major")],
                                                 added=[("e", "1")], removed=[("b", "1"), ("d", "2")])

        change = scan.changes(previous, current)

        self.assertTrue(change["release_changed"])
        self.assertEqual(change["dependency_state"], "ok")
        self.assertEqual(change["upgraded"], [{"package": "a", "ecosystem": "golang", "from": "1", "to": "2",
                                               "location": "go.mod", "direction": "upgrade", "level": "major"}])
        self.assertEqual([item["package"] for item in change["downgraded"]], ["x"])
        self.assertEqual(change["added"], ["e@1"])
        self.assertEqual(change["removed"], ["b@1", "d@2"])
        self.assertEqual(change["new_vulnerabilities"][0]["new"]["reason"], "new package")
        self.assertEqual([item["id"] for item in change["new_vulnerabilities"]], ["NEW"])
        self.assertEqual([item["id"] for item in change["resolved_vulnerabilities"]], ["OLD"])
        self.assertTrue(change["any"])
        self.assertTrue(scan.changes(None, current)["baseline"])

    def test_dependency_changes_need_the_sbom_last_week_was_built_from(self):
        previous = {"ref": "v1", "components": [component("a", "1")], "vulnerabilities": [], "sbom_sha256": "s1"}
        current = {"ref": "v1", "components": [component("a", "2")], "vulnerabilities": None,
                   "sbomlyze_diff": sbomlyze_diff("other", "s2", [("a", "1", "2")])}

        change = scan.changes(previous, current)

        self.assertEqual(change["dependency_state"], "unavailable")
        self.assertIn("not the one last week", change["dependency_reason"])
        self.assertEqual(change["advisory_state"], "unavailable")
        entry = scan.history_entry("2026-11-08", {**current, "changes": change})
        self.assertEqual((entry["upgraded"], entry["new_vulnerabilities"]), (None, None))
        # Weeks before SBOM digests: accepted only when the SBOM comes from the run that recorded last week.
        del previous["sbom_sha256"]
        current["sbomlyze_diff"]["baseline"] = {"run_id": "7"}
        self.assertEqual(scan.changes(previous, current, {"previous_run_id": 7})["dependency_state"], "ok")
        self.assertEqual(scan.changes(previous, current, {"previous_run_id": 8})["dependency_state"], "unavailable")
        self.assertEqual(scan.changes({**previous, "stale": True}, current, {"previous_run_id": 7})["dependency_state"], "unavailable")

    def test_alias_changes_do_not_make_an_advisory_new_and_resolved(self):
        old, new = finding("GO-2026-5774", "chi"), finding("GHSA-3fxj-6jh8-hvhx", "chi")
        new["aliases"] = ["GO-2026-5774"]
        moved = finding("GHSA-2", "x")
        bumped = dict(moved, version="2")
        previous = {"ref": "v1", "components": [component("chi", "1"), component("x", "1")], "vulnerabilities": [old, moved],
                    "scanned_at": "2026-11-02T00:00:00Z"}
        fresh = dict(finding("GHSA-3", "chi"), osv_published="2026-11-05T00:00:00Z", osv_modified="2026-11-05T00:00:00Z")
        current = {"ref": "v1", "components": [component("chi", "1"), component("x", "2")], "vulnerabilities": [new, bumped, fresh]}

        change = scan.changes(previous, current)

        self.assertEqual([item["id"] for item in change["new_vulnerabilities"]], ["GHSA-3"])
        self.assertEqual(change["new_vulnerabilities"][0]["new"],
                         {"reason": "unchanged version", "published": "2026-11-05T00:00:00Z",
                          "modified": "2026-11-05T00:00:00Z", "advisory": "published since last scan"})
        self.assertEqual(change["resolved_vulnerabilities"], [])
        self.assertEqual(change["still_affected_version_changed"],
                         [{"id": "GHSA-2", "package": "x", "ecosystem": "golang", "from": ["1"], "to": ["2"]}])

    def test_resolved_only_changes_count_as_changes(self):
        project = {"ref": "v1", "components": [component("a", "1")], "vulnerabilities": [],
                   "workflow_audit": {"findings": []}}
        previous = {**project, "workflow_audit": {"findings": [{"rule": "r", "file": "f", "note": "n"}]}}
        self.assertTrue(scan.changes(previous, project)["any"])

    def test_osv_coverage_tells_unchecked_packages_from_unreported_advisories(self):
        report = {"results": [{"source": {"path": "/src/package-lock.json"}, "packages": [
            {"package": {"name": "form-data", "version": "2.5.1", "ecosystem": "npm", "purl": "pkg:npm/form-data@2.5.1?source=LOCAL"}},
            {"package": {"name": "left-pad", "version": "1.3.0", "ecosystem": "npm", "purl": "pkg:npm/left-pad@1.3.0"}},
        ]}]}
        osv = checks.parse_osv_report(report, ["/src/"])
        grype = [dict(finding("GHSA-a", "form-data"), ecosystem="npm", version="2.5.1", location="package-lock.json", locations=["package-lock.json"]),
                 dict(finding("GHSA-b", "left-pad"), ecosystem="npm", version="1.3.0", location="package-lock.json", locations=["package-lock.json"]),
                 dict(finding("GHSA-c", "asteval"), ecosystem="pypi", version="1.0.6", location="setup.py", locations=["setup.py"])]

        result = checks.cross_reference(grype, osv)

        self.assertEqual(result["coverage"], {"not checked": 2, "not reported": 1})
        self.assertIn("no registry source", grype[0]["osv_coverage"]["reasons"][0])
        self.assertEqual(grype[2]["osv_coverage"]["reasons"], ["setup.py: not read by OSV-Scanner"])
        # A report made without --all-packages says nothing about coverage.
        partial = checks.parse_osv_report({"results": [{"source": {"path": "go.mod"}, "packages": [
            {"package": {"name": "x", "version": "1", "ecosystem": "Go"}, "groups": [{"ids": ["GO-1"]}],
             "vulnerabilities": [{"id": "GO-1", "published": "2026-01-01T00:00:00Z", "modified": "2026-02-01T00:00:00Z"}]}]}]}, [])
        self.assertIsNone(partial["packages"])
        self.assertEqual((partial["groups"][0]["published"], partial["groups"][0]["path"]), ("2026-01-01T00:00:00Z", "go.mod"))

    def test_recorded_osv_api_responses_replay_without_the_network(self):
        grype = [dict(finding("GHSA-a", "form-data"), ecosystem="npm", version="2.5.1", purl="pkg:npm/form-data@2.5.1",
                      aliases=["CVE-2025-7783"]),
                 dict(finding("GHSA-b", "left-pad"), ecosystem="npm", version="1.3.0", purl="pkg:npm/left-pad@1.3.0"),
                 dict(finding("X-1", "thing"), ecosystem="hackage", version="1")]
        evidence = {"queried_at": "2026-11-08T00:00:00+00:00",
                    "queries": [{"package": {"ecosystem": "npm", "name": "form-data"}, "version": "2.5.1"},
                                {"package": {"ecosystem": "npm", "name": "left-pad"}, "version": "1.3.0"}],
                    "results": [{"vulns": [{"id": "GHSA-a", "modified": "2026-09-10T00:00:00Z"}]}, {}],
                    "records": {"GHSA-a": {"id": "GHSA-a", "published": "2025-07-21T00:00:00Z", "modified": "2026-09-10T00:00:00Z"}}}
        grype[2]["osv_api"] = {"state": "unsupported ecosystem"}

        result = checks.apply_osv_api(grype, evidence)

        self.assertEqual(result["states"], {"confirmed": 1, "not reported": 1})
        self.assertEqual(grype[0]["osv_api"]["published"], "2025-07-21T00:00:00Z")
        self.assertEqual(checks.osv_api_query("guava", "maven", "pkg:maven/com.google.guava/guava@1"), ("Maven", "com.google.guava:guava"))

    def test_cvss_scores_map_to_severity_buckets(self):
        self.assertEqual([checks.cvss_bucket(value) for value in ("9.8", "7.5", "5.3", "2.0", "", None)],
                         ["Critical", "High", "Medium", "Low", "Unknown", "Unknown"])

    def test_osv_cross_reference_uses_aliases_and_package(self):
        grype = [finding("GHSA-1", "a"), finding("GHSA-2", "b")]
        grype[0]["aliases"] = ["CVE-1"]
        osv = {"groups": [
            {"ids": ["GO-1", "CVE-1"], "package": "a", "version": "1", "ecosystem": "Go", "severity": "High", "score": "7.5"},
            {"ids": ["GHSA-2"], "package": "other", "version": "1", "ecosystem": "Go", "severity": "Low", "score": "2"},
        ]}

        result = checks.cross_reference(grype, osv)

        self.assertEqual([item["osv_confirmed"] for item in grype], [True, False])
        self.assertEqual((result["advisories"], result["confirmed"], len(result["osv_only"])), (2, 1, 1))
        self.assertFalse(checks.cross_reference(None, osv)["available"])

    def test_osv_confirmation_needs_the_same_ecosystem_package_and_version(self):
        def group(ids, package, version, ecosystem):
            return {"ids": ids, "package": package, "version": version, "ecosystem": ecosystem, "severity": "High", "score": "7"}

        grype = [finding("GHSA-1", "a"), {**finding("GHSA-1", "a"), "version": "3"},
                 {**finding("GHSA-3", "IDNA"), "ecosystem": "pypi", "version": "3.7"},
                 {**finding("GHSA-4", "jetty-webapp"), "ecosystem": "maven", "version": "9.3.3"},
                 {**finding("GHSA-5", "x"), "ecosystem": "npm"}]
        osv = {"groups": [group(["GHSA-1"], "a", "v3", "Go"), group(["GHSA-3"], "idna", "3.7.0", "PyPI"),
                          group(["GHSA-4"], "org.eclipse.jetty:jetty-webapp", "9.3.3", "Maven"),
                          group(["GHSA-5"], "x", "1", "PyPI")]
                + [group([f"GHSA-only-{index}"], "b", "1", "Go") for index in range(150)]}

        result = checks.cross_reference(grype, osv)

        # Version 1 of package a is not confirmed by OSV's finding for version 3; an npm match is not
        # confirmed by a PyPI package of the same name.
        self.assertEqual([item["osv_confirmed"] for item in grype], [False, True, True, True, False])
        self.assertEqual(len(result["osv_only"]), 151)

    def test_release_verdict_keeps_provenance_signature_and_immutability_apart(self):
        def verdict(*methods, checksums=False):
            return checks.integrity_verdict({"methods": [{"method": m, "status": st} for m, st in methods],
                                             "checksums_published": checksums})

        immutable = ("github-immutable-release", "verified")
        self.assertEqual(verdict(immutable), "immutable")
        self.assertEqual(verdict(("cosign", "signed-other-identity"), immutable), "signed")
        self.assertEqual(verdict(("cosign", "key-signature")), "signed")
        self.assertEqual(verdict(("cosign", "verified")), "verified")
        self.assertEqual(verdict(("slsa-verifier", "verified")), "verified")
        self.assertEqual(verdict(("github-attestation", "verified"), immutable), "verified")
        self.assertEqual(verdict(("cosign", "failed")), "unverified")
        self.assertEqual(verdict(checksums=True), "checksums-only")
        self.assertEqual(verdict(), "none")
        self.assertEqual(checks.integrity_dimensions([{"method": "cosign", "status": "signed-other-identity", "signer": "email:a@b"},
                                                     {"method": "github-immutable-release", "status": "verified"}]),
                         {"build_provenance": None, "signature": "other-identity", "signer": "email:a@b", "immutable_release": True})

    def test_signer_identity_is_read_from_the_signing_certificate(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = pathlib.Path(temporary.name)
        made = subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                               "-keyout", str(root / "key.pem"), "-out", str(root / "cert.pem"), "-days", "1", "-subj", "/",
                               "-addext", "subjectAltName=email:keyless@example.iam.gserviceaccount.com"],
                              capture_output=True, check=False)
        if made.returncode != 0:
            self.skipTest("openssl cannot create a test certificate here")
        der = subprocess.run(["openssl", "x509", "-in", str(root / "cert.pem"), "-outform", "DER"], capture_output=True, check=True).stdout
        bundle = root / "a.sigstore.json"
        bundle.write_text(json.dumps({"verificationMaterial": {"certificate": {"rawBytes": base64.b64encode(der).decode()}}}))
        wrapped = root / "a.pem"
        wrapped.write_bytes(base64.b64encode((root / "cert.pem").read_bytes()))

        expected = "email:keyless@example.iam.gserviceaccount.com"
        self.assertEqual(checks.certificate_identity({"bundle": bundle}), expected)
        self.assertEqual(checks.certificate_identity({"sig": root / "x", "cert": wrapped}), expected)
        self.assertIsNone(checks.certificate_identity({"key_signature": root / "x"}))

    def test_linux_amd64_release_asset_selection(self):
        assets = [{"name": name, "size": 1000} for name in (
            "tool_1.0_linux_arm64.tar.gz", "tool_1.0_linux_amd64.tar.gz", "tool_1.0_linux_amd64.tar.gz.sig",
            "tool_1.0_linux_amd64.sbom.json", "tool_1.0_checksums.txt", "tool_1.0_darwin_amd64.tar.gz",
            "tool-1.0-x86_64.rpm", "helper_1.0_linux_amd64.tar.gz")]

        selected = checks.select_linux_asset(assets, "owner/tool")

        self.assertEqual(selected["name"], "tool_1.0_linux_amd64.tar.gz")
        self.assertIsNone(checks.select_linux_asset([{"name": "tool.whl", "size": 10}], "owner/tool"))
        raw = checks.select_linux_asset([{"name": "slsa-verifier-linux-amd64", "size": 10}], "owner/slsa-verifier")
        self.assertEqual(raw["name"], "slsa-verifier-linux-amd64")
        for names, expected in (
            (["sops-v3.13.3.darwin.amd64", "sops-v3.13.3.linux.amd64", "sops-v3.13.3.amd64.exe"], "sops-v3.13.3.linux.amd64"),
            (["kube-linter-darwin", "kube-linter-linux", "kube-linter-linux_arm64"], "kube-linter-linux"),
            (["tracee-x86_64.v0.24.1.tar.gz", "checksum-x86_64.v0.24.1.txt"], "tracee-x86_64.v0.24.1.tar.gz"),
        ):
            chosen = checks.select_linux_asset([{"name": name, "size": 10} for name in names], "owner/" + names[0].split("-")[0])
            self.assertEqual(chosen["name"], expected)

    def test_govulncheck_stream_parsing_and_reachability(self):
        stream = '{"config": {}}\n{"SBOM": {"go_version": "go1.24.1", "modules": [{"path": "x/net"}]}}\n' \
                 '{"osv": {"id": "GO-1", "aliases": ["CVE-1"], "summary": "bad"}}\n' \
                 '{"finding": {"osv": "GO-1", "fixed_version": "v2", "trace": [{"module": "x/net", "version": "v1", "package": "x/net/http", "function": "Get"}]}}\n'
        objects = checks.json_stream(stream)
        self.assertEqual(len(objects), 4)
        go = {"modules": ["x/net"], "findings": [{"id": "GO-1", "aliases": ["CVE-1"], "level": "symbol", "module": "x/net", "version": "v1"}]}
        grype = [finding("CVE-1", "x/net"), finding("CVE-9", "x/net"), finding("CVE-8", "x/dev-only")]

        checks.annotate_reachability(grype, go)

        self.assertEqual([item["in_binary"] for item in grype],
                         ["vulnerable code in binary", "vulnerable code not in binary", "not in released binary"])

    def test_govulncheck_keeps_each_module_an_advisory_affects_and_joins_on_the_version(self):
        stream = "\n".join(json.dumps(item) for item in [
            {"osv": {"id": "GO-1", "aliases": ["CVE-1"]}},
            {"finding": {"osv": "GO-1", "trace": [{"module": "stdlib", "version": "v1.26.5", "package": "net/http", "function": "Get"}]}},
            {"finding": {"osv": "GO-1", "trace": [{"module": "golang.org/x/net", "version": "v0.56.0", "package": "x", "function": "F"}]}},
            {"finding": {"osv": "GO-1", "trace": [{"module": "golang.org/x/net", "version": "v0.56.0"}]}},
        ])
        findings = checks.govulncheck_findings(checks.json_stream(stream))
        self.assertEqual([(item["module"], item["level"]) for item in findings], [("stdlib", "symbol"), ("golang.org/x/net", "symbol")])
        go = {"findings": findings, "modules": ["golang.org/x/net", "golang.org/x/text"],
              "module_versions": {"golang.org/x/net": "v0.56.0", "golang.org/x/text": "v0.9.0"}}
        grype = [dict(finding("CVE-1", "golang.org/x/net"), version="v0.56.0"),
                 dict(finding("CVE-1", "golang.org/x/text"), version="v0.8.0")]
        checks.annotate_reachability(grype, go)
        self.assertEqual([item["in_binary"] for item in grype], ["vulnerable code in binary", "different version in binary"])
        self.assertEqual(grype[1]["binary_version"], "v0.9.0")
        self.assertEqual(scan.in_binary_counts(go), {"total": 1, "stdlib": 1, "dependencies": 1, "records": 2})
        project = {"vulnerabilities": [grype[0]], "go_binary": go}
        self.assertEqual([(item["package"], item["version"]) for item in site_exports.binary_matches(project)], [("stdlib", "v1.26.5")])

    def test_govulncheck_failures_are_classified_not_dropped(self):
        def completed(code, stdout="", stderr=""):
            return subprocess.CompletedProcess([], code, stdout, stderr)
        binary = pathlib.Path("/tmp/x/tool")
        cases = [
            (completed(1, stderr="govulncheck: unrecognized binary format"), "unreadable"),
            (completed(1, stderr="creating client: unrecognized vulndb format"), "transient"),
            (completed(0, stdout="{not json"), "failed"),
            (completed(0, stdout='{"SBOM": {"modules": []}}'), "unreadable"),
        ]
        for result, kind in cases:
            with unittest.mock.patch.object(checks, "run", return_value=result):
                self.assertEqual(checks.govulncheck_binary(binary)["kind"], kind, result.stderr or result.stdout)
        with unittest.mock.patch.object(checks, "run", side_effect=subprocess.TimeoutExpired("govulncheck", 1)):
            self.assertEqual(checks.govulncheck_binary(binary)["kind"], "transient")
        ok = completed(0, stdout='{"config": {"db": "d"}}\n{"SBOM": {"go_version": "go1.26.1", "modules": [{"path": "x"}]}}')
        with unittest.mock.patch.object(checks, "run", return_value=ok):
            self.assertEqual(checks.govulncheck_binary(binary)["go_version"], "go1.26.1")

    def test_go_binaries_are_told_apart_by_build_information(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        go, packed = pathlib.Path(temporary.name) / "go", pathlib.Path(temporary.name) / "packed"
        go.write_bytes(b"\x7fELF" + b"\0" * 100 + checks.GO_BUILDINFO + b"\0" * 100)
        packed.write_bytes(b"\x7fELF" + b"UPX!" * 100)
        self.assertTrue(checks.is_go_binary(go))
        self.assertFalse(checks.is_go_binary(packed))

    def release_check_state(self, *, assets=None, go_files=("tool",), results=(), extract=None, download=None):
        """Run release_checks for a Go tool with the network and scanners replaced; returns the summary."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        work = pathlib.Path(temporary.name)
        files = [work / name for name in ("tool", "helper", "packed", "fourth")]
        target = {"repository": "o/tool", "assets": [{"name": "tool_linux_amd64.tar.gz", "size": 10, "browser_download_url": "u"}]
                  if assets is None else assets}
        summary = {"manifests": ["go.mod"], "errors": []}
        answers = iter(results)
        patches = [
            unittest.mock.patch.object(checks, "download", side_effect=download),
            unittest.mock.patch.object(checks, "extract_binaries", side_effect=extract, return_value=files),
            unittest.mock.patch.object(checks, "is_go_binary", side_effect=lambda path: path.name in go_files),
            unittest.mock.patch.object(checks, "govulncheck_binary", side_effect=lambda binary, raw: next(answers)),
            unittest.mock.patch.object(checks, "release_integrity", return_value={"verdict": "unsigned"}),
            unittest.mock.patch.object(scan, "RETRY_DELAY", 0),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        try:
            scan.release_checks(target, summary, work, work)
        except RuntimeError:
            summary["raised"] = True
        return summary

    def test_every_way_a_go_binary_goes_unanalyzed_has_its_own_state(self):
        result = {"binary": "tool", "go_version": "go1.26.1", "findings": [], "modules": [], "module_versions": {}}
        transient = {"error": "govulncheck exited with 1: database", "kind": "transient"}
        unreadable = {"error": "no Go build information (x)", "kind": "unreadable"}

        analyzed = self.release_check_state(go_files=("tool", "helper"), results=[result])
        self.assertEqual(analyzed["go_binary_status"], {"state": "analyzed", "attempts": 1, "other_go_binaries": ["helper"]})
        self.assertEqual(analyzed["go_binary"]["asset"], "tool_linux_amd64.tar.gz")

        retried = self.release_check_state(results=[transient, result])
        self.assertEqual(retried["go_binary_status"]["attempts"], 2)

        failed = self.release_check_state(results=[transient, transient])
        self.assertEqual(failed["go_binary_status"]["state"], "govulncheck-error")
        self.assertIn("database", failed["go_binary_status"]["reason"])
        self.assertNotIn("go_binary", failed)
        self.assertNotIn("UPX", failed["go_binary_note"])

        self.assertEqual(self.release_check_state(go_files=(), results=[])["go_binary_status"]["state"], "unreadable-binary")
        # Three larger native executables do not hide a Go binary.
        fourth = self.release_check_state(go_files=("fourth",), results=[dict(result, binary="fourth")])
        self.assertEqual((fourth["go_binary_status"]["state"], fourth["go_binary"]["binary"]), ("analyzed", "fourth"))
        self.assertEqual(self.release_check_state(results=[unreadable])["go_binary_status"]["state"], "unreadable-binary")
        self.assertEqual(self.release_check_state(assets=[])["go_binary_status"],
                         {"state": "no-eligible-asset", "reason": "the release has no files"})
        broken = self.release_check_state(download=RuntimeError("asset exceeds size limit"))
        self.assertEqual(broken["go_binary_status"]["state"], "download-failed")
        self.assertTrue(broken["raised"])

        self.assertEqual(scan.no_release_status({"release_lookup_error": "Not Found (HTTP 404)"})["state"], "no-release")
        self.assertEqual(scan.no_release_status({})["state"], "no-release")
        self.assertEqual(scan.no_release_status({"release_lookup_error": "API rate limit exceeded"})["state"], "release-lookup-failed")
        self.assertTrue(scan.has_go_module(["cmd/go.mod"]))
        self.assertFalse(scan.has_go_module(["notgo.mod"]))

    def test_an_unanalyzed_binary_is_no_comparison_not_zero_change(self):
        go = {"go_version": "go1.26.1", "findings": [{"id": "GO-1", "aliases": [], "level": "symbol", "module": "x", "version": "1"}]}
        analyzed = {"ref": "v1", "components": [], "go_binary": go, "go_binary_status": {"state": "analyzed"}}
        missing = {"ref": "v1", "components": [], "go_binary_status": {"state": "no-eligible-asset", "reason": "none"}}
        lost = scan.changes(analyzed, missing)
        self.assertEqual(lost["in_binary_state"], "unavailable")
        self.assertEqual(lost["binary_analysis"], {"from": "analyzed", "to": "no-eligible-asset"})
        self.assertTrue(lost["any"])
        entry = scan.history_entry("2026-11-22", {**missing, "changes": lost})
        self.assertIsNone(entry["in_binary_new"])
        self.assertEqual(entry["go_binary_state"], "no-eligible-asset")
        self.assertEqual(scan.changes(missing, analyzed)["binary_analysis"]["to"], "analyzed")
        # Without last week's record (a re-run with no Git history) there is nothing to compare either.
        unknown = scan.changes(None, analyzed, {"previous_unavailable": "no Git history"})
        self.assertIsNone(scan.history_entry("2026-11-22", {**analyzed, "changes": unknown})["in_binary_new"])
        self.assertNotIn("in_binary_state", scan.changes(None, {"ref": "v1", "components": []}, {"previous_unavailable": "x"}))
        # A week recorded before states existed tells nothing: no transition is invented.
        self.assertNotIn("binary_analysis", scan.changes({"ref": "v1", "components": []}, missing))
        # A non-Go tool keeps its 0 and no state.
        other = scan.changes({"ref": "v1", "components": []}, {"ref": "v1", "components": []})
        self.assertNotIn("in_binary_state", other)
        entry = scan.history_entry("2026-11-22", {"ref": "v1", "changes": other})
        self.assertEqual((entry["in_binary_new"], entry["go_binary_state"]), (0, None))
        # Last week's binary result kept after a failed scan is not this week's analysis.
        self.assertEqual(scan.binary_state({"go_binary": go, "stale": True}), None)

    def test_a_go_tool_whose_scan_fails_early_is_not_called_a_non_go_tool(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        target = {"repository": "o/tool", "ref": "v1", "ref_kind": "release"}
        failed = subprocess.CompletedProcess([], 1, "", "syft: boom")
        with unittest.mock.patch.object(scan, "fetch_manifests", return_value=("abc", ["go.mod"])), \
                unittest.mock.patch.object(checks, "osv_scan", return_value={"groups": []}), \
                unittest.mock.patch.object(scan, "run", return_value=failed):
            summary = scan.scan_target(target, pathlib.Path(temporary.name), None, "sbomlyze")
        self.assertEqual(summary["go_binary_status"]["state"], "check-failed")
        self.assertIsNone(summary.get("components"))

    def go_week(self, directory, go=None, status=None, components=True):
        project = {"id": "o__tool", "repository": "o/tool", "name": "tool", "ref": "v1", "ref_kind": "release",
                   "errors": [] if components else ["syft failed"], "manifests": ["go.mod"], "scanned_at": "2026-11-01T00:00:00Z"}
        if components:
            project.update(components=[component("x", "1")], vulnerabilities=[])
        if go:
            project["go_binary"] = go
        if status:
            project["go_binary_status"] = status
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "shard-0.json").write_text(json.dumps({"tools": {}, "projects": [project]}))

    def test_a_failed_week_and_the_week_after_it_have_no_binary_change_count(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = pathlib.Path(temporary.name)
        data = root / "data"
        go = lambda advisory: {"go_version": "go1.26.1", "binary": "tool", "asset": "a.tgz", "main_module": "",
                               "findings": [{"id": advisory, "aliases": [], "level": "symbol", "module": "x", "version": "1"}]}
        self.go_week(root / "w1", go("GO-1"), {"state": "analyzed", "attempts": 1})
        self.go_week(root / "w2", status={"state": "check-failed", "reason": "the scan failed"}, components=False)
        self.go_week(root / "w3", go("GO-2"), {"state": "analyzed", "attempts": 1})
        for week, date in (("w1", "2026-11-01"), ("w2", "2026-11-08"), ("w3", "2026-11-15")):
            self.publish(root / week, data, date)
            self.assertEqual(scan.audit_publication(data, root / week, date), [], week)
            if week == "w2":
                stored = json.loads((data / "projects" / "o__tool.json").read_text())
                self.assertEqual(stored["latest"]["go_binary_status"]["state"], "retained")
                self.assertIsNone(stored["history"][-1]["in_binary_new"])
        history = json.loads((data / "projects" / "o__tool.json").read_text())["history"]
        self.assertIsNone(history[-1]["in_binary_new"])
        site = root / "site"
        with unittest.mock.patch("sys.argv", ["build", "--output", str(site), "--supply-chain-data", str(data)]):
            self.assertEqual(build_site.main(), 0)
        overview = (site / "index.html").read_text()
        self.assertIn("Released Go binary analysis changed (1)", overview)
        self.assertIn("binary analyzed again", overview)
        self.assertNotIn("No project changed this week", overview)
        history_table = (site / "projects" / "o" / "tool" / "index.html").read_text().split('id="history"')[1].split("</table>")[0]
        self.assertIn("binary analyzed again", history_table)
        self.assertEqual(history[-1]["binary_analysis"], {"from": "retained", "to": "analyzed"})
        # The audit notices a published state that is not the scan's.
        path = data / "projects" / "o__tool.json"
        stored = json.loads(path.read_text())
        stored["latest"]["go_binary_status"] = {"state": "no-release"}
        path.write_text(json.dumps(stored))
        self.assertTrue(any("published binary state" in item for item in scan.audit_publication(data, root / "w3", "2026-11-15")))
        # A week recorded before binary states existed is not held to them.
        legacy = {"id": "o__tool", "go_binary": {"findings": []}}
        self.assertEqual(scan.published_binary_problems(legacy, {"go_binary": {"findings": []}}, {"in_binary_new": 0}), [])

    def test_the_audit_requires_a_result_and_raw_output_for_an_analyzed_binary(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        evidence = pathlib.Path(temporary.name)
        summary = {"id": "o__tool", "manifests": ["go.mod"], "go_binary_status": {"state": "analyzed"}}
        self.assertEqual(len(scan.binary_status_problems(summary, evidence)), 1)
        summary["go_binary"] = {"findings": []}
        self.assertIn("without its raw output", scan.binary_status_problems(summary, evidence)[0])
        (evidence / "govulncheck.json").write_text("{}")
        self.assertEqual(scan.binary_status_problems(summary, evidence), [])
        self.assertEqual(scan.binary_status_problems({"id": "old", "manifests": ["go.mod"]}, evidence), [])

    def test_site_says_not_analyzed_instead_of_zero(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = pathlib.Path(temporary.name)
        data, site = root / "data", root / "site"
        go_match = dict(finding("GHSA-g", "x/net"), ecosystem="golang")
        projects = [
            {"id": "hashicorp__vault", "repository": "hashicorp/vault", "name": "vault", "ref": "v2", "ref_kind": "release",
             "components": [component("x/net", "1")], "errors": [], "vulnerabilities": [go_match], "manifests": ["go.mod"],
             "go_binary_status": {"state": "no-eligible-asset", "reason": "the release has no files"}},
            {"id": "sqlmapproject__sqlmap", "repository": "sqlmapproject/sqlmap", "name": "sqlmap", "ref": "1.0", "ref_kind": "release",
             "components": [component("six", "1", "pypi")], "errors": [], "vulnerabilities": []},
        ]
        (root / "shards").mkdir()
        (root / "shards" / "shard-0.json").write_text(json.dumps({"tools": {}, "projects": projects}))
        self.publish(root / "shards", data, "2026-11-22")
        argv = ["build", "--output", str(site), "--supply-chain-data", str(data)]
        with unittest.mock.patch("sys.argv", argv):
            self.assertEqual(build_site.main(), 0)
        overview = (site / "index.html").read_text()
        self.assertIn("1 Go tool not analyzed", overview)
        self.assertRegex(overview, r'title="no Linux amd64 release file: the release has no files">not analyzed<')
        self.assertIn('title="Not a Go tool">n/a<', overview)
        page = (site / "projects" / "hashicorp" / "vault" / "index.html").read_text()
        self.assertIn("Not analyzed this week.", page)
        self.assertIn("Whether their vulnerable code ships is unknown", page)
        badge = json.loads((site / "badges" / "hashicorp" / "vault" / "in-binary.json").read_text())
        self.assertEqual(badge["message"], "not analyzed")
        self.assertFalse((site / "badges" / "sqlmapproject" / "sqlmap" / "in-binary.json").exists())
        rows = {row["repository"]: row for row in csv.DictReader(io.StringIO((site / "data" / "projects.csv").read_text()))}
        self.assertEqual((rows["hashicorp/vault"]["go_binary_state"], rows["sqlmapproject/sqlmap"]["go_binary_state"]),
                         ("no-eligible-asset", ""))
        matches = list(csv.DictReader(io.StringIO((site / "data" / "matches.csv").read_text())))
        self.assertEqual(matches[0]["binary_analysis"], "no-eligible-asset")
        advisory = (site / "advisories" / "GHSA-g" / "index.html").read_text()
        self.assertIn(">not analyzed<", advisory)
        self.assertIn("no Linux amd64 release file", advisory)

    def write_shard(self, directory, ref, components, vulnerabilities, errors=None, sbom=None, diff=None):
        project = {
            "id": "gitleaks__gitleaks", "repository": "gitleaks/gitleaks", "name": "gitleaks",
            "description": "Detect <secrets>.", "category": "Secrets", "ref": ref, "ref_kind": "release",
            "released_at": "2026-10-01T00:00:00Z", "commit": "abc", "scanned_at": "2026-11-01T00:00:00Z",
            "manifests": ["go.mod"], "errors": errors or [],
        }
        if components is not None:
            project.update(components=components, vulnerabilities=vulnerabilities,
                           compliance={"standards": {"ntia": {"score": 71, "passed": 5, "total": 7, "failed_checks": []}}})
            if sbom:
                project["sbom_sha256"] = sbom
            if diff:
                project["sbomlyze_diff"] = diff
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "shard-0.json").write_text(json.dumps({"tools": {"syft": "1", "grype": "2"}, "projects": [project]}))

    def test_weekly_publication_history_and_site(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = pathlib.Path(temporary.name)
        data = root / "data"
        self.write_shard(root / "week1", "v1", [component("a", "1")], [], sbom="s1")
        self.write_shard(root / "week2", "v2", [component("a", "2")], [finding("GHSA-9", "a", "Critical")], sbom="s2",
                         diff=sbomlyze_diff("s1", "s2", [("a", "1", "2")]))
        self.write_shard(root / "week3", "v2", None, None, errors=["clone failed"])
        for week, date in (("week1", "2026-11-01"), ("week2", "2026-11-08"), ("week3", "2026-11-15")):
            self.publish(root / week, data, date)

        stored = json.loads((data / "projects" / "gitleaks__gitleaks.json").read_text())
        self.assertEqual([item["date"] for item in stored["history"]], ["2026-11-01", "2026-11-08", "2026-11-15"])
        self.assertEqual(stored["history"][1]["upgraded"], 1)
        self.assertEqual(stored["history"][1]["new_vulnerabilities"], 1)
        self.assertTrue(stored["latest"]["stale"])
        self.assertEqual(stored["latest"]["components"], [component("a", "2")])

        site = root / "site"
        corrections_file = root / "corrections.json"
        corrections_file.write_text(json.dumps({"method_changes": [
            {"date": "2026-11-08", "summary": "Development dependencies are now scanned.", "pr": 1}]}))
        argv = ["build", "--output", str(site), "--supply-chain-data", str(data), "--corrections", str(corrections_file)]
        with unittest.mock.patch("sys.argv", argv):
            self.assertEqual(build_site.main(), 0)
        overview = (site / "index.html").read_text()
        page = (site / "projects" / "gitleaks" / "gitleaks" / "index.html").read_text()
        # Only the week after the method change is marked; the latest week (2026-11-15) compares like with like.
        self.assertEqual((site / "history" / "index.html").read_text().count("scan method changed"), 1)
        self.assertNotIn("The scan method changed", overview)
        self.assertIn("Development dependencies are now scanned.", (site / "corrections" / "index.html").read_text())
        self.assertIn("Weekly supply-chain report", overview)
        self.assertIn("projects/gitleaks/gitleaks/index.html", overview)
        self.assertIn("The latest scan failed", page)
        self.assertIn("GHSA-9", page)
        self.assertIn("Detect &lt;secrets&gt;.", page)
        self.assertNotIn("Detect <secrets>", page)
        self.assertIn('id="gitleaks-gitleaks"', overview)
        self.assertIn('id="adv-ghsa-9-a-1"', page)
        self.assertIn("history/2026-11-15/index.html#gitleaks-gitleaks", page)
        self.assertIn("predates run-level provenance", page)
        corrections = (site / "corrections" / "index.html").read_text()
        self.assertIn("cargo-audit", corrections)
        self.assertIn("gh attestation verify", (site / "verify" / "index.html").read_text())
        for path in ("history/index.html", "history/2026-11-08/index.html", "data/index.json", "style.css"):
            self.assertTrue((site / path).is_file(), path)

    def publish(self, shards, data, date, enrichment=None, **environment):
        """Publish with only the given GitHub Actions variables, so tests behave the same in CI."""
        argv = ["scan", "publish", "--shards-dir", str(shards), "--data-dir", str(data), "--date", date]
        if enrichment:
            argv += ["--enrichment-dir", str(enrichment)]
        clean = {key: value for key, value in os.environ.items() if not key.startswith("GITHUB_")}
        with unittest.mock.patch("sys.argv", argv), unittest.mock.patch.dict(os.environ, {**clean, **environment}, clear=True):
            self.assertEqual(scan.main(), 0)

    def test_an_incomplete_or_out_of_order_week_is_not_published(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = pathlib.Path(temporary.name)
        data = root / "data"
        target = {"repository": "gitleaks/gitleaks"}
        self.write_shard(root / "ok", "v1", [component("a", "1")], [])
        plan = root / "targets.json"
        plan.write_text(json.dumps({"targets": [target], "shards": [[target]]}))

        def attempt(shards, date, plan_shards):
            plan.write_text(json.dumps({"targets": [target], "shards": plan_shards}))
            argv = ["scan", "publish", "--shards-dir", str(shards), "--data-dir", str(data), "--date", date, "--targets", str(plan)]
            with unittest.mock.patch("sys.argv", argv):
                return scan.main()

        other = {"repository": "zricethezav/other"}
        with self.assertRaisesRegex(ValueError, "shard 1 has no results"):
            attempt(root / "ok", "2026-11-01", [[target], [other]])
        with self.assertRaisesRegex(ValueError, "zricethezav/other has no result"):
            attempt(root / "ok", "2026-11-01", [[target, other]])
        with self.assertRaisesRegex(ValueError, "was not a planned target"):
            attempt(root / "ok", "2026-11-01", [[other]])
        duplicate = root / "duplicate"
        duplicate.mkdir()
        shard = json.loads((root / "ok" / "shard-0.json").read_text())
        shard["projects"] *= 2
        (duplicate / "shard-0.json").write_text(json.dumps(shard))
        with self.assertRaisesRegex(ValueError, "appears 2 times"):
            attempt(duplicate, "2026-11-01", [[target]])
        self.assertFalse(data.exists())

        self.assertEqual(attempt(root / "ok", "2026-11-08", [[target]]), 0)
        with self.assertRaisesRegex(ValueError, "earlier than the latest recorded week"):
            attempt(root / "ok", "2026-11-01", [[target]])

    def test_scorecard_errors_name_the_actual_cause(self):
        def fail(error):
            return unittest.mock.patch("urllib.request.urlopen", side_effect=error)

        with fail(urllib.error.HTTPError("u", 404, "missing", {}, io.BytesIO())):
            self.assertIn("not in the OpenSSF public dataset", checks.scorecard("a/b", False)["error"])
        with fail(urllib.error.URLError("timed out")):
            self.assertIn("could not be reached (timed out)", checks.scorecard("a/b", False)["error"])
        old = io.BytesIO(json.dumps({"date": "2020-01-01", "score": 5}).encode())
        with unittest.mock.patch("urllib.request.urlopen", return_value=unittest.mock.MagicMock(__enter__=lambda self: old)):
            error = checks.scorecard("a/b", False)["error"]
        self.assertIn("days old (limit 30)", error)
        self.assertIn("budget was used", error)

    def test_publication_records_provenance_checksums_and_scorecard_source(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = pathlib.Path(temporary.name)
        data = root / "data"
        self.write_shard(root / "week1", "v1", [component("a", "1")], [])
        shard = json.loads((root / "week1" / "shard-0.json").read_text())
        shard["projects"][0]["scorecard"] = {"score": 6.2, "date": "2026-10-30", "source": "openssf-api", "checks": []}
        shard["environment"] = {"shard": 0, "runner": {"os": "ubuntu24"}, "grype_db": {"built": "2026-11-01"}}
        (root / "week1" / "shard-0.json").write_text(json.dumps(shard))
        self.write_shard(root / "week2", "v1", [component("a", "1")], [])
        self.publish(root / "week1", data, "2026-11-01", GITHUB_RUN_ID="7", GITHUB_RUN_ATTEMPT="2",
                     GITHUB_REPOSITORY="o/r", GITHUB_EVENT_NAME="schedule")
        run = json.loads((data / "runs" / "2026-11-01.json").read_text())
        self.assertEqual(run["provenance"]["run"]["id"], 7)
        self.assertEqual(run["provenance"]["run"]["reason"], "scheduled weekly scan (re-run attempt 2)")
        self.assertEqual(run["provenance"]["run"]["url"], "https://github.com/o/r/actions/runs/7/attempts/2")
        self.assertEqual(run["provenance"]["shards"][0]["runner"], {"os": "ubuntu24"})
        self.assertEqual(run["projects"][0]["scorecard_source"], "openssf-api")
        self.publish(root / "week2", data, "2026-11-08")
        row = json.loads((data / "runs" / "2026-11-08.json").read_text())["projects"][0]
        self.assertEqual((row["scorecard"], row["scorecard_source"], row["scorecard_date"]), (6.2, "carried-forward", "2026-10-30"))
        listed = (data / "SHA256SUMS").read_text()
        self.assertIn("  projects/gitleaks__gitleaks.json\n", listed)
        self.assertNotIn("SHA256SUMS", listed)
        self.assertEqual(scan.verify_tree(data), [])

        # A hand edit anywhere is caught by recomputation or by the checksum list.
        path = data / "projects" / "gitleaks__gitleaks.json"
        stored = json.loads(path.read_text())
        stored["history"][0]["dependencies"] = 99
        path.write_text(json.dumps(stored))
        problems = scan.verify_tree(data)
        self.assertTrue(any("differs from its history entry: dependencies" in item for item in problems), problems)
        self.assertTrue(any("does not match its SHA256SUMS digest" in item for item in problems), problems)

    def test_rerun_of_a_week_keeps_the_replaced_run_and_compares_with_the_previous_week(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = pathlib.Path(temporary.name)
        data = root / "data"
        data.mkdir()

        def git(*arguments):
            subprocess.run(["git", "-C", str(data), *arguments], check=True, capture_output=True)

        def commit(message):
            git("add", "--all")
            git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "--quiet", "-m", message)

        git("init", "--quiet")
        self.write_shard(root / "week1", "v1", [component("a", "1")], [], sbom="s1")
        self.write_shard(root / "week2", "v2", [component("a", "2")], [], sbom="s2", diff=sbomlyze_diff("s1", "s2", [("a", "1", "2")]))
        self.publish(root / "week1", data, "2026-11-01", GITHUB_RUN_ID="1")
        commit("week 1")
        self.publish(root / "week2", data, "2026-11-08", GITHUB_RUN_ID="2")
        commit("week 2")
        git("tag", "report-2026-11-08")
        self.publish(root / "week2", data, "2026-11-08", GITHUB_RUN_ID="3")
        commit("week 2 again")

        stored = json.loads((data / "projects" / "gitleaks__gitleaks.json").read_text())
        self.assertEqual(len(stored["latest"]["changes"]["upgraded"]), 1, "re-run must compare with 2026-11-01")
        run = json.loads((data / "runs" / "2026-11-08.json").read_text())
        self.assertEqual(run["supersedes"], "runs/superseded/2026-11-08/2-1.json")
        self.assertEqual(json.loads((data / run["supersedes"]).read_text())["provenance"]["run"]["id"], 2)
        problems, count = scan.verify_history(data, ["report-2026-11-08"])
        self.assertEqual((problems, count), ([], 3))

        # Rewriting an earlier week is reported.
        path = data / "runs" / "2026-11-01.json"
        path.write_text(path.read_text().replace('"v1"', '"v0"'))
        commit("rewrite")
        problems, _ = scan.verify_history(data, [])
        self.assertTrue(any("rewrites runs/2026-11-01.json" in item for item in problems), problems)

    def test_the_accuracy_audit_reports_a_published_week_that_differs_from_its_scan(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = pathlib.Path(temporary.name)
        data = root / "data"
        vulnerable = dict(finding("GHSA-1", "a"), locations=["api/go.mod", "go.mod"], location="api/go.mod")
        self.write_shard(root / "week1", "v1", [component("a", "1")], [], sbom="s1")
        self.write_shard(root / "week2", "v2", [component("a", "2")], [vulnerable], sbom="s2",
                         diff=sbomlyze_diff("s1", "s2", [("a", "1", "2")]))
        self.publish(root / "week1", data, "2026-11-01")
        self.publish(root / "week2", data, "2026-11-08")
        self.assertEqual(scan.audit_publication(data, root / "week2", "2026-11-08"), [])

        path = data / "projects" / "gitleaks__gitleaks.json"
        stored = json.loads(path.read_text())
        stored["latest"]["vulnerabilities"][0]["locations"] = ["go.mod"]
        stored["history"][-1]["upgraded"] = 0
        path.write_text(json.dumps(stored))
        problems = scan.audit_publication(data, root / "week2", "2026-11-08")
        self.assertTrue(any("published vulnerabilities differs" in item and "locations" in item for item in problems), problems)
        self.assertTrue(any("history upgraded = 0" in item for item in problems), problems)

    @staticmethod
    def write_enrichment(directory, kev_ids, epss, added=None):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "kev.json").write_text(json.dumps({"catalogVersion": "1", "vulnerabilities": [
            {"cveID": cve, "dateAdded": (added or {}).get(cve, "2026-11-02")} for cve in kev_ids]}))
        rows = "".join(f"{cve},{score},0.9\n" for cve, score in epss.items())
        (directory / "epss_scores.csv.gz").write_bytes(gzip.compress(
            f"#model_version:v1,score_date:2026-11-01T00:00:00Z\ncve,epss,percentile\n{rows}".encode()))
        (directory / "enrichment.json").write_text(json.dumps({
            "fetched_at": "2026-11-01T00:00:00+00:00", "kev": {"version": "1", "count": len(kev_ids)}, "epss": {"version": "v1"}}))

    def test_kev_and_epss_are_applied_at_publish_and_new_kev_listings_are_changes(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = pathlib.Path(temporary.name)
        data = root / "data"
        vulnerable = finding("GHSA-k", "a")
        vulnerable["aliases"] = ["CVE-2026-1"]
        for week in ("week1", "week2"):
            self.write_shard(root / week, "v1", [component("a", "1")], [dict(vulnerable)])
        self.write_enrichment(root / "e1", [], {"CVE-2026-1": 0.02})
        self.write_enrichment(root / "e2", ["CVE-2026-1"], {"CVE-2026-1": 0.5})
        self.publish(root / "week1", data, "2026-11-01", enrichment=root / "e1")
        self.publish(root / "week2", data, "2026-11-08", enrichment=root / "e2")

        stored = json.loads((data / "projects" / "gitleaks__gitleaks.json").read_text())
        match = stored["latest"]["vulnerabilities"][0]
        self.assertEqual(match["kev"], {"date_added": "2026-11-02", "cve": "CVE-2026-1"})
        self.assertEqual(match["epss"], {"score": 0.5, "percentile": 0.9, "cve": "CVE-2026-1"})
        self.assertEqual([item["id"] for item in stored["latest"]["changes"]["kev_new"]], ["GHSA-k"])
        self.assertTrue(stored["latest"]["changes"]["any"])
        self.assertEqual((stored["history"][0]["kev"], stored["history"][1]["kev"], stored["history"][1]["kev_new"]), (0, 1, 1))
        run = json.loads((data / "runs" / "2026-11-08.json").read_text())
        self.assertEqual(run["provenance"]["enrichment"]["kev"]["version"], "1")
        self.assertEqual(run["provenance"]["enrichment"]["kev"]["cve_ids"], ["CVE-2026-1"])
        self.assertEqual(stored["latest"]["changes"]["kev_method"], "snapshot difference")
        self.assertEqual((match["kev_cves"], match["kev_snapshot"]), (["CVE-2026-1"], "1"))
        self.assertEqual(scan.verify_tree(data), [])

        # Without enrichment, matches carry no kev key: "not checked" rather than "not listed".
        unchecked = [dict(vulnerable)]
        enrichment.annotate(unchecked, None)
        self.assertNotIn("kev", unchecked[0])

    def test_a_new_match_for_a_cve_already_in_kev_is_not_newly_listed(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = pathlib.Path(temporary.name)
        data = root / "data"
        old, fresh, listed = finding("GHSA-old", "a"), finding("GHSA-new", "b"), finding("GHSA-listed", "c")
        old["aliases"], fresh["aliases"], listed["aliases"] = ["CVE-2026-1"], ["CVE-2026-2"], ["CVE-2026-3"]
        components = [component("a", "1"), component("b", "1"), component("c", "1")]
        self.write_shard(root / "week1", "v1", components, [dict(listed)])
        self.write_shard(root / "week2", "v1", components, [old, fresh, dict(listed)])
        self.write_enrichment(root / "e1", ["CVE-2026-1"], {})
        self.write_enrichment(root / "e2", ["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"], {},
                              added={"CVE-2026-1": "2026-10-27", "CVE-2026-2": "2026-11-04", "CVE-2026-3": "2026-10-20"})
        self.publish(root / "week1", data, "2026-11-01", enrichment=root / "e1")
        self.publish(root / "week2", data, "2026-11-08", enrichment=root / "e2")

        stored = json.loads((data / "projects" / "gitleaks__gitleaks.json").read_text())
        # GHSA-old: new match, CVE already listed. GHSA-new: listed since last scan. GHSA-listed: status changed.
        self.assertEqual(sorted(item["id"] for item in stored["latest"]["changes"]["kev_new"]), ["GHSA-listed", "GHSA-new"])
        self.assertEqual(stored["history"][1]["kev"], 3)

    def test_site_counts_every_severity_and_writes_advisories_exports_feeds_and_badges(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = pathlib.Path(temporary.name)
        data, site = root / "data", root / "site"
        shared_ghsa = finding("GHSA-s", "x/net")
        shared_ghsa["aliases"] = ["CVE-2026-7"]
        shared_ghsa["in_binary"] = "vulnerable code in binary"
        shared_cve = finding("CVE-2026-7", "x/net")
        shared_cve["aliases"] = ["GHSA-s"]
        projects = [
            {"id": "gitleaks__gitleaks", "repository": "gitleaks/gitleaks", "name": "gitleaks", "ref": "v1", "ref_kind": "release",
             "components": [component("x/net", "1")], "errors": [],
             "vulnerabilities": [shared_ghsa, finding("GHSA-u", "x/net", "Unknown"), finding("GHSA-n", "x/net", "Negligible")],
             "go_binary": {"go_version": "go1.24", "binary": "gitleaks", "asset": "a.tar.gz", "main_module": "",
                           "findings": [{"id": "GO-1", "aliases": ["GHSA-s"], "level": "symbol", "module": "x/net",
                                         "version": "1", "summary": "Bad =parsing"},
                                        # Standard library: never declared in a manifest, so Grype cannot match it.
                                        {"id": "GO-STD", "aliases": ["CVE-2026-8"], "level": "symbol", "module": "stdlib",
                                         "version": "v1.24.0", "fixed_version": "v1.24.1", "summary": "net/http flaw"},
                                        {"id": "GO-MOD", "aliases": [], "level": "module", "module": "x/other", "version": "1"}]},
             "release_integrity": {"verdict": "verified"}},
            {"id": "aquasecurity__trivy", "repository": "aquasecurity/trivy", "name": "trivy", "ref": "v2", "ref_kind": "release",
             "components": [component("x/net", "1")], "errors": [], "vulnerabilities": [shared_cve]},
        ]
        (root / "shards").mkdir()
        (root / "shards" / "shard-0.json").write_text(json.dumps({"tools": {}, "projects": projects}))
        self.write_enrichment(root / "e", ["CVE-2026-7", "CVE-2026-8"], {"CVE-2026-7": 0.3})
        self.publish(root / "shards", data, "2026-11-01", enrichment=root / "e")
        # Data published before 2026-11-08 compared same-day re-runs; the first week must still read as a first scan.
        stored_path = data / "projects" / "gitleaks__gitleaks.json"
        stored = json.loads(stored_path.read_text())
        stored["latest"]["changes"] = {"any": True, "baseline": False, "scorecard": {"from": 8, "to": 8.2}}
        stored_path.write_text(json.dumps(stored))
        run_path = data / "runs" / "2026-11-01.json"
        run = json.loads(run_path.read_text())
        run["projects"][0]["change_any"] = True
        run_path.write_text(json.dumps(run))
        (data / scan.CHECKSUMS_FILE).unlink()
        argv = ["build", "--output", str(site), "--supply-chain-data", str(data)]
        with unittest.mock.patch("sys.argv", argv):
            self.assertEqual(build_site.main(), 0)

        overview = (site / "index.html").read_text()
        self.assertIn("4 matches of any severity", overview)
        self.assertIn('title="Unknown or negligible severity">Unknown</th>', overview)
        self.assertIn('table class="sortable" id="projects-table"', overview)
        self.assertTrue((site / "report.js").is_file())
        self.assertNotIn("8.2", overview)
        self.assertNotIn('class="changed"', overview)
        self.assertIn("First scan", (site / "projects" / "gitleaks" / "gitleaks" / "index.html").read_text())
        self.assertIn("No attested week has been published yet", (site / "verify" / "index.html").read_text())

        # GHSA-s and CVE-2026-7 alias each other: one advisory page listing both tools.
        page = (site / "advisories" / "GHSA-s" / "index.html").read_text()
        self.assertFalse((site / "advisories" / "CVE-2026-7").exists())
        self.assertIn("trivy", page)
        self.assertIn("gitleaks", page)
        self.assertIn("Bad =parsing", page)
        self.assertIn("not analyzed", page)
        self.assertNotIn("noindex", page)
        self.assertIn("noindex", (site / "advisories" / "GHSA-u" / "index.html").read_text())
        self.assertIn('href="../../../advisories/GHSA-s/index.html"',
                      (site / "projects" / "gitleaks" / "gitleaks" / "index.html").read_text())

        project = (site / "projects" / "gitleaks" / "gitleaks" / "index.html").read_text()
        self.assertIn("template=report-finding-dispute.yml", project)
        self.assertIn("advisory=GHSA-s", project)
        self.assertIn("badges%2Fgitleaks%2Fgitleaks%2Frelease.json", project)
        self.assertEqual(json.loads((site / "badges/gitleaks/gitleaks/in-binary.json").read_text())["message"], "2")
        self.assertFalse((site / "badges/aquasecurity/trivy/in-binary.json").exists())

        matches = list(csv.DictReader(io.StringIO((site / "data" / "matches.csv").read_text())))
        self.assertEqual(len(matches), 5)
        binary_row = next(row for row in matches if row["source"] == "govulncheck")
        self.assertEqual((binary_row["advisory"], binary_row["package"], binary_row["kev"], binary_row["in_binary"]),
                         ("GO-STD", "stdlib", "true", "vulnerable code in binary"))
        # A govulncheck-only advisory gets its own page, links both ways, and counts as shipped; a module-level
        # finding (imported, function not compiled in) does not.
        std_page = (site / "advisories" / "GO-STD" / "index.html").read_text()
        self.assertIn("govulncheck only", std_page)
        self.assertIn("net/http flaw", std_page)
        self.assertFalse((site / "advisories" / "GO-MOD").exists())
        self.assertIn('href="../../../advisories/GO-STD/index.html"', project)
        self.assertIn('id="adv-go-std-stdlib-v1-24-0"', project)
        self.assertIn("2</div><div class=\"small\">advisories with vulnerable code shipped", overview)
        self.assertEqual({row["canonical_advisory"] for row in matches if row["package"] == "x/net" and row["kev"] == "true"}, {"GHSA-s"})
        self.assertEqual(len(list(csv.DictReader(io.StringIO((site / "data" / "advisories.csv").read_text())))), 4)
        self.assertEqual(len(list(csv.DictReader(io.StringIO((site / "data" / "projects.csv").read_text())))), 2)

        for html in site.rglob("*.html"):
            ids = re.findall(r'\sid="([^"]+)"', html.read_text())
            self.assertEqual(len(ids), len(set(ids)), html.relative_to(site))

        feed = ElementTree.parse(site / "feed.xml").getroot()
        atom = "{http://www.w3.org/2005/Atom}"
        self.assertEqual([entry.find(atom + "id").text for entry in feed.findall(atom + "entry")],
                         ["tag:rezmoss.github.io,2026:week/2026-11-01"])
        project_feed = ElementTree.parse(site / "projects" / "gitleaks" / "gitleaks" / "feed.xml").getroot()
        self.assertEqual(len(project_feed.findall(atom + "entry")), 1)

        # Every relative link and asset in the built site must resolve to a file, and every #fragment to an id.
        broken = []
        for html in site.rglob("*.html"):
            for target in re.findall(r'(?:href|src)="([^"?]*)', html.read_text()):
                if not target or re.match(r"[a-z]+:", target):
                    continue
                path, _, fragment = target.partition("#")
                resolved = (html.parent / urllib.parse.unquote(path)).resolve() if path else html
                if resolved.is_dir():
                    resolved = resolved / "index.html"
                if not resolved.is_file():
                    broken.append(f"{html.relative_to(site)} -> {target}")
                elif fragment and f'id="{fragment}"' not in resolved.read_text():
                    broken.append(f"{html.relative_to(site)} -> {target} (no such id)")
        self.assertEqual(broken, [])

    def test_a_project_that_left_the_catalog_is_only_shown_historically(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = pathlib.Path(temporary.name)
        data, site = root / "data", root / "site"
        self.write_shard(root / "week1", "v1", [component("a", "1")], [])
        shard = json.loads((root / "week1" / "shard-0.json").read_text())
        retired = {**shard["projects"][0], "id": "awslabs__git-secrets", "repository": "awslabs/git-secrets", "name": "git-secrets",
                   "vulnerabilities": [finding("GHSA-gone", "a", "Critical")]}
        shard["projects"].append(retired)
        (root / "week1" / "shard-0.json").write_text(json.dumps(shard))
        self.write_shard(root / "week2", "v1", [component("a", "1")], [])
        self.publish(root / "week1", data, "2026-11-01")
        self.publish(root / "week2", data, "2026-11-08")
        argv = ["build", "--output", str(site), "--supply-chain-data", str(data)]
        with unittest.mock.patch("sys.argv", argv):
            self.assertEqual(build_site.main(), 0)

        for path in ("index.html", "data/matches.csv", "data/projects.csv", "data/advisories.csv", "advisories/index.html", "feed.xml"):
            self.assertNotIn("git-secrets", (site / path).read_text(), path)
        self.assertFalse((site / "advisories" / "GHSA-gone").exists())
        self.assertFalse((site / "badges" / "awslabs" / "git-secrets").exists())
        page = (site / "projects" / "awslabs" / "git-secrets" / "index.html").read_text()
        self.assertIn("No longer scanned", page)
        self.assertIn("noindex", page)

    def test_csv_cells_are_never_spreadsheet_formulas(self):
        self.assertEqual([site_exports.csv_cell(value) for value in ("=cmd", "+1+1", "@x", "-2", "-x", None, True)],
                         ["'=cmd", "'+1+1", "'@x", "-2", "'-x", "", "true"])

    def test_every_manual_override_is_documented(self):
        pins = json.loads((ROOT / "benchmarks/supply-chain/release-tags.json").read_text())["projects"]
        for name, entry in pins.items():
            self.assertTrue(entry.get("reason") and entry.get("added") and entry.get("pr"), name)
        corrections = json.loads((ROOT / "benchmarks/supply-chain/corrections.json").read_text())
        for entry in corrections["entries"]:
            self.assertTrue(entry.get("date") and entry.get("summary") and (entry.get("pr") or entry.get("link")), entry)
        for entry in corrections.get("method_changes") or []:
            self.assertTrue(entry.get("date") and entry.get("summary") and (entry.get("pr") or entry.get("link")), entry)
        for entry in corrections.get("disputes") or []:
            self.assertTrue(entry.get("date") and entry.get("repository") and entry.get("advisory") and entry.get("status")
                            and entry.get("summary") and (entry.get("pr") or entry.get("link")), entry)
        documented = corrections["catalog_exceptions"]
        for path in sorted((ROOT / "tools").glob("*.json")):
            tool = json.loads(path.read_text())
            if (tool.get("listing") or {}).get("exception"):
                meta = documented.get(path.stem) or {}
                self.assertTrue(meta.get("added") and meta.get("pr"), f"{path.name} has an undocumented catalog exception")


class CatalogChangesTest(unittest.TestCase):
    def test_removal_reasons_come_from_the_tool_status(self):
        legacy = {"section": "legacy", "status_changed": "2026-11-15"}
        archived = {"automated": dict(legacy, status="archived")}
        unmaintained = {"automated": dict(legacy, status="unmaintained", last_commit="2025-11-12")}
        self.assertIn("archived upstream", build_site.removal_reason(archived, "2026-11-15"))
        self.assertIn("last commit 2025-11-12", build_site.removal_reason(unmaintained, "2026-11-15"))
        self.assertEqual(build_site.removal_reason(None, "2026-11-15"), "removed from the catalog")
        # Back to active since, or reclassified after that week: no specific reason is claimed.
        self.assertEqual(build_site.removal_reason({"automated": {"section": "active", "status": "active"}}, "2026-11-15"),
                         "left the active catalog")
        self.assertEqual(build_site.removal_reason(archived, "2026-11-08"), "left the active catalog")

    def test_added_and_removed_projects_between_weeks(self):
        previous = [{"repository": "a/one", "name": "one"}, {"repository": "b/two", "name": "two"}]
        current = [{"repository": "b/two", "name": "two"}, {"repository": "c/three", "name": "three"},
                   {"repository": "d/four", "name": "four"}]
        tools = {"a/one": {"automated": {"section": "legacy", "status": "archived", "status_changed": "2026-12-20"}}}
        added, removed = build_site.catalog_changes(previous, current, {"d/four"}, tools, "2026-12-20")
        self.assertEqual([(entry["repository"], reason) for entry, reason in added],
                         [("c/three", "added to the catalog"), ("d/four", "back in the active catalog")])
        self.assertEqual([(entry["repository"], reason) for entry, reason in removed],
                         [("a/one", "repository archived upstream; moved to Legacy")])


class SbomlyzeReportTest(unittest.TestCase):
    def test_the_html_report_is_kept_when_nothing_changed(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = pathlib.Path(temporary.name)
        sbom = root / "sbom.cdx.json"
        sbom.write_text("{}")
        binary = root / "sbomlyze"
        binary.write_text('#!/bin/sh\ncase "$*" in *--json*) echo \'{"diff": {"digest_coverage": {}}}\';; '
                          '*) echo "<html>no changes</html>";; esac\n')
        binary.chmod(0o755)
        summary = scan.sbomlyze_diff(str(binary), sbom, sbom, root / "out" / "sbomlyze-diff.html")
        self.assertEqual((summary["added"], summary["removed"], summary["changed"]), (0, 0, 0))
        self.assertEqual(summary["html"], "sbomlyze-diff.html")
        self.assertIn("no changes", (root / "out" / "sbomlyze-diff.html").read_text())


class FileChangeLinksTest(unittest.TestCase):
    STORED = {"latest": {"commit": "bbb"}, "history": [{"date": "2026-12-06", "commit": "aaa"}, {"date": "2026-12-13", "commit": "bbb"}]}

    def test_commits_come_from_the_last_two_weeks(self):
        self.assertEqual(build_site.file_change_commits(self.STORED), ("aaa", "bbb"))
        self.assertIsNone(build_site.file_change_commits(dict(self.STORED, latest={"commit": "bbb", "stale": True})))
        self.assertIsNone(build_site.file_change_commits({"latest": {"commit": "bbb"}, "history": self.STORED["history"][1:]}))

    def test_links_point_at_one_file(self):
        path = ".github/workflows/build-and-release.yml"
        links = build_site.file_change_links("o/r", ("aaa", "bbb"), "/" + path)
        digest = "20e0e050358c0425896e7b9edb659fec4ed949bb350a35841c0d616e1971cc6b"  # sha256 of the path: GitHub's diff anchor
        self.assertIn(f"https://github.com/o/r/compare/aaa...bbb#diff-{digest}", links)
        self.assertIn(f"https://github.com/o/r/blob/aaa/{path}", links)
        self.assertIn(f"https://github.com/o/r/blob/bbb/{path}", links)
        one = build_site.file_change_links("o/r", ("aaa", "bbb"), path, ["c1"])
        self.assertIn(f'href="https://github.com/o/r/commit/c1#diff-{digest}">diff</a>', one)
        self.assertNotIn("/compare/", one)
        several = build_site.file_change_links("o/r", ("aaa", "bbb"), path, [f"c{index}000000" for index in range(7)])
        self.assertIn("diff in 7 commits:", several)
        self.assertEqual(several.count("/commit/"), build_site.MAX_FILE_COMMITS)
        self.assertIn(f'href="https://github.com/o/r/commits/bbb/{path}">all</a>', several)

    def test_file_commits_start_after_the_previous_commit(self):
        calls = []

        def api(url):
            calls.append(url)
            if url.endswith("/commits/aaa"):
                return {"commit": {"committer": {"date": "2026-12-04T15:50:22Z"}}}
            return [{"sha": "c2"}, {"sha": "c1"}, {"sha": "aaa"}]

        with unittest.mock.patch.object(build_site, "github_api", api):
            self.assertEqual(build_site.file_commits("o/r", ("aaa", "bbb"), "/go.mod"), ["c2", "c1"])
        self.assertIn("sha=bbb&path=go.mod&since=2026-12-04T15%3A50%3A22Z", calls[1])

    def test_only_listed_file_rows_of_the_sbomlyze_page_change(self):
        page = ("<table><tr><td>/go.mod</td></tr></table><summary>📄 File Changes (1, not package drift)</summary>"
                "<table><tr><th>Path</th></tr><tr><td>/go.mod</td></tr><tr><td>/other</td></tr></table>")
        result = build_site.link_sbomlyze_file_changes(page, "o/r", ("aaa", "bbb"), ["go.mod"])
        self.assertTrue(result.startswith("<table><tr><td>/go.mod</td></tr></table>"))
        self.assertIn("<td>/go.mod <span", result)
        self.assertIn("<td>/other</td>", result)
        self.assertEqual(build_site.link_sbomlyze_file_changes("<p>no changes</p>", "o/r", ("aaa", "bbb"), ["go.mod"]), "<p>no changes</p>")


if __name__ == "__main__":
    unittest.main()
