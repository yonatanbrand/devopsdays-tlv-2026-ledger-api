package lab.gate_test

import rego.v1

valid_build_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "test-key",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

valid_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "test-key",
	"predicate": {"failed": 0},
}

valid_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "test-key",
	"predicate": {"critical": 0, "high": 1},
}

dev_base := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [valid_build_identity, valid_unit_test],
}

staging_base := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [valid_build_identity, valid_unit_test, valid_security_scan],
}

# Rule 1: no verified build-identity

test_deny_no_build_identity if {
	"no verified build-identity evidence" in data.lab.gate.deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [valid_unit_test],
	}
}

test_allow_build_identity_present if {
	d := data.lab.gate.deny with input as dev_base
	not "no verified build-identity evidence" in d
}

# Rule 2: commit signature not verified

test_deny_signature_not_verified if {
	"commit signature not verified" in data.lab.gate.deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			{
				"kind": "build-identity",
				"verified": true,
				"signer": "test-key",
				"predicate": {"signatureVerified": false, "tree": "abc123"},
			},
			valid_unit_test,
		],
	}
}

test_allow_signature_verified if {
	d := data.lab.gate.deny with input as dev_base
	not "commit signature not verified" in d
}

# Rule 3: tree mismatch

test_deny_tree_mismatch if {
	"build-identity tree does not match expected content" in data.lab.gate.deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			{
				"kind": "build-identity",
				"verified": true,
				"signer": "test-key",
				"predicate": {"signatureVerified": true, "tree": "different"},
			},
			valid_unit_test,
		],
	}
}

test_allow_tree_matches if {
	d := data.lab.gate.deny with input as dev_base
	not "build-identity tree does not match expected content" in d
}

# Rule 4: unit-test evidence

test_deny_no_unit_test if {
	"no verified unit-test evidence" in data.lab.gate.deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [valid_build_identity],
	}
}

test_deny_unit_test_failed if {
	"unit tests failed" in data.lab.gate.deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			valid_build_identity,
			{
				"kind": "unit-test",
				"verified": true,
				"signer": "test-key",
				"predicate": {"failed": 2},
			},
		],
	}
}

test_allow_unit_test_passed if {
	d := data.lab.gate.deny with input as dev_base
	not "no verified unit-test evidence" in d
	not "unit tests failed" in d
}

# Rule 5: STAGING security-scan

test_deny_no_security_scan_staging if {
	"no verified security-scan evidence" in data.lab.gate.deny with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [valid_build_identity, valid_unit_test],
	}
}

test_deny_critical_findings_staging if {
	"security scan found critical findings" in data.lab.gate.deny with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [
			valid_build_identity,
			valid_unit_test,
			{
				"kind": "security-scan",
				"verified": true,
				"signer": "test-key",
				"predicate": {"critical": 1, "high": 0},
			},
		],
	}
}

test_allow_scan_clean_staging if {
	d := data.lab.gate.deny with input as staging_base
	not "no verified security-scan evidence" in d
	not "security scan found critical findings" in d
}
