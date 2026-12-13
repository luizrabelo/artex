package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Regression (h-scope-agent-company-scope-global-recompute-reattribution):
// the agent path must not claim assets owned by another company (derived) or
// seize unowned assets, because inserting the rule triggers a global
// attribution recompute. Explicit links are never touched by the recompute
// and therefore never conflict; keyword hints never attribute.
func TestAddScopeForAgentRejectsThirdPartyClaims(t *testing.T) {
	d, _, cs := testSetup(t)
	defer d.Close()

	stamp := time.Now().UnixNano()
	victim, _, err := cs.UpsertCompany(fmt.Sprintf("Agent Guard Victim %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupCompany(d, victim)
	actor, _, err := cs.UpsertCompany(fmt.Sprintf("Agent Guard Actor %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupCompany(d, actor)

	domain := fmt.Sprintf("agent-guard-%d.invalid", stamp)
	if _, _, _, errs := cs.AddScope(victim, []string{domain}, "test setup"); len(errs) > 0 {
		t.Fatal(errs)
	}
	var victimAssetID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain) VALUES ('root_domain',$1,$1) RETURNING id`, domain).Scan(&victimAssetID); err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, victimAssetID)
	if err := cs.RecomputeAttribution(); err != nil {
		t.Fatal(err)
	}
	ownerOf := func(id int64) (*int64, string) {
		var owner *int64
		var source string
		if err := d.QueryRow(`SELECT company_id, company_source FROM assets WHERE id=$1`, id).Scan(&owner, &source); err != nil {
			t.Fatalf("read asset %d: %v", id, err)
		}
		return owner, source
	}
	if owner, source := ownerOf(victimAssetID); owner == nil || *owner != victim || source != "scope" {
		t.Fatalf("setup: asset owner=%v source=%q, want victim/%v scope", owner, source, victim)
	}

	// Agent path tries to claim the victim's domain: rejected, no rule
	// inserted, ownership untouched.
	added, _, _, errs := cs.AddScopeForAgent(actor, []string{domain}, "agent attempt")
	if added != 0 {
		t.Errorf("conflicting domain: added=%d, want 0 (errs=%v)", added, errs)
	}
	if len(errs) == 0 || !strings.Contains(errs[0], "operator must declare") {
		t.Errorf("conflicting domain: errs=%v, want an operator-declaration refusal", errs)
	}
	if rules, err := cs.GetScope(actor); err != nil || len(rules) != 0 {
		t.Errorf("conflicting domain: actor scope=%v err=%v, want no rules inserted", rules, err)
	}
	if owner, _ := ownerOf(victimAssetID); owner == nil || *owner != victim {
		t.Errorf("conflicting domain: asset owner changed to %v, want victim %d", owner, victim)
	}

	// Unowned assets are also protected: claiming them by assertion is the
	// same global-recompute hazard.
	unownedDomain := fmt.Sprintf("agent-guard-unowned-%d.invalid", stamp)
	var unownedAssetID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain) VALUES ('root_domain',$1,$1) RETURNING id`, unownedDomain).Scan(&unownedAssetID); err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, unownedAssetID)
	if added, _, _, errs := cs.AddScopeForAgent(actor, []string{unownedDomain}, "agent attempt"); added != 0 || len(errs) == 0 {
		t.Errorf("unowned domain: added=%d errs=%v, want rejection", added, errs)
	}

	// Explicit links are out of the recompute's reach, so a rule over an
	// explicitly-owned asset does not conflict and is accepted (it simply
	// never reassigns that asset).
	explicitCompany, _, err := cs.UpsertCompany(fmt.Sprintf("Agent Guard Explicit %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupCompany(d, explicitCompany)
	explicitDomain := fmt.Sprintf("agent-guard-explicit-%d.invalid", stamp)
	var explicitAssetID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,company_id,company_source) VALUES ('root_domain',$1,$1,$2,'explicit') RETURNING id`, explicitDomain, explicitCompany).Scan(&explicitAssetID); err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, explicitAssetID)
	if added, _, _, errs := cs.AddScopeForAgent(actor, []string{explicitDomain}, "agent attempt"); added != 1 || len(errs) > 0 {
		t.Errorf("explicit-only domain: added=%d errs=%v, want accepted without conflict", added, errs)
	}
	if owner, source := ownerOf(explicitAssetID); owner == nil || *owner != explicitCompany || source != "explicit" {
		t.Errorf("explicit asset changed: owner=%v source=%q", owner, source)
	}

	// Legitimate agent additions still work: a fresh domain with no assets
	// and a keyword hint (never attributing).
	freshDomain := fmt.Sprintf("agent-guard-fresh-%d.invalid", stamp)
	added, _, _, errs = cs.AddScopeForAgent(actor, []string{freshDomain, "agent guard hint"}, "agent legit")
	if added != 2 || len(errs) > 0 {
		t.Errorf("legit agent lines: added=%d errs=%v, want 2 added and no errors", added, errs)
	}
}
