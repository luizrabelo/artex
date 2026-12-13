package db

import (
	"strings"
	"testing"
)

func TestVerificationUpdateValidate(t *testing.T) {
	ok := []VerificationUpdate{
		{VerificationStatus: VerificationUnverified},
		{VerificationStatus: VerificationVerifying, ConfidenceLevel: ConfidenceLow},
		{VerificationStatus: VerificationVerified, POELevel: POEReproduced,
			ConfidenceLevel: ConfidenceHigh, ConfidenceRationale: "reproduced twice from clean env"},
		{VerificationStatus: VerificationVerified, POELevel: POEExploited,
			ConfidenceRationale: "shell obtained"},
		{VerificationStatus: VerificationRefuted, CounterEvidence: "patched build rejects payload",
			ConfidenceRationale: "tested on fixed build"},
		{VerificationStatus: VerificationInconclusive},
		{VerificationStatus: VerificationVerifying, RetestFindingID: i64p(7)},
	}
	for i, u := range ok {
		u := u
		if err := u.Validate(); err != nil {
			t.Errorf("case %d (%+v): unexpected error %v", i, u, err)
		}
	}
	bad := []VerificationUpdate{
		{VerificationStatus: ""},
		{VerificationStatus: "done"},
		{VerificationStatus: VerificationVerifying, POELevel: "pwned"},
		{VerificationStatus: VerificationVerifying, ConfidenceLevel: "certain"},
		// verified needs a real proof level and a rationale
		{VerificationStatus: VerificationVerified, ConfidenceRationale: "trust me"},
		{VerificationStatus: VerificationVerified, POELevel: POENone, ConfidenceRationale: "trust me"},
		{VerificationStatus: VerificationVerified, POELevel: POEObserved},
		// refuted needs counter-evidence and a rationale
		{VerificationStatus: VerificationRefuted, ConfidenceRationale: "nope"},
		{VerificationStatus: VerificationRefuted, CounterEvidence: "patched"},
		// caps
		{VerificationStatus: VerificationVerifying, ConfidenceRationale: strings.Repeat("x", MaxConfidenceRationaleLen+1)},
		{VerificationStatus: VerificationVerifying, CounterEvidence: strings.Repeat("x", MaxCounterEvidenceLen+1)},
		// linkage must be positive when present
		{VerificationStatus: VerificationVerifying, RetestFindingID: i64p(0)},
		{VerificationStatus: VerificationVerifying, RetestFindingID: i64p(-3)},
	}
	for i, u := range bad {
		u := u
		if err := u.Validate(); err == nil {
			t.Errorf("case %d (%+v): expected validation error", i, u)
		}
	}
}

func TestPOERankOrdering(t *testing.T) {
	if !(POERank("") == POERank(POENone) && POERank(POENone) < POERank(POEObserved) &&
		POERank(POEObserved) < POERank(POEReproduced) && POERank(POEReproduced) < POERank(POEExploited)) {
		t.Fatalf("bad POE ranking: ''=%d none=%d observed=%d reproduced=%d exploited=%d",
			POERank(""), POERank(POENone), POERank(POEObserved), POERank(POEReproduced), POERank(POEExploited))
	}
}
