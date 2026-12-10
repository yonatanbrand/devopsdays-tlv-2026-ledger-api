package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

ev(kind) := [e |
	some e in input.evidence
	e.kind == kind
	e.verified == true
]

deny contains "no verified build-identity evidence" if count(ev("build-identity")) == 0

deny contains "commit signature not verified" if {
	some e in ev("build-identity")
	e.predicate.signatureVerified == false
}

deny contains "build-identity tree does not match expected content" if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
}

deny contains "no verified unit-test evidence" if count(ev("unit-test")) == 0

deny contains "unit tests failed" if {
	some e in ev("unit-test")
	e.predicate.failed > 0
}

deny contains "no verified security-scan evidence" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

deny contains "security scan found critical findings" if {
	input.stage == "STAGING"
	some e in ev("security-scan")
	e.predicate.critical > 0
}

required_role := "Release Manager"

deny contains "no verified release-approval evidence" if {
	input.stage == "PROD"
	count(ev("release-approval")) == 0
}

deny contains "release-approval is not from role Release Manager" if {
	input.stage == "PROD"
	count(ev("release-approval")) > 0
	count([a | some a in ev("release-approval"); a.predicate.role == required_role]) == 0
}
