package skills

import (
	"path/filepath"
	"strings"
	"testing"

	"logccino/internal/store"
)

func TestSkillRegistryCRUDAndSeed(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "skills.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	reg := NewRegistry(st)
	if err := reg.SeedDefaults(); err != nil {
		t.Fatalf("SeedDefaults: %v", err)
	}
	if err := reg.SeedDefaults(); err != nil {
		t.Fatalf("2nd SeedDefaults not idempotent: %v", err)
	}

	all, err := reg.List(false)
	if err != nil || len(all) != 4 {
		t.Fatalf("expected 4 seeded skills, got %d (err=%v)", len(all), err)
	}

	// Invalid slug rejected
	if _, err := reg.Create(Skill{Name: "Bad Slug!", Title: "X", Description: "D", Instructions: "I", Enabled: true}); err == nil {
		t.Fatal("expected invalid slug error")
	}

	created, err := reg.Create(Skill{
		Name:         "custom-edr-triage",
		Title:        "Custom EDR Playbook",
		Description:  "Check parent_process chains",
		Category:     "triage",
		Instructions: "Inspect parent_process and command_line.",
		Tags:         "edr",
		Version:      "v1",
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if created.ID <= 0 || created.Name != "custom-edr-triage" {
		t.Fatalf("unexpected created skill: %+v", created)
	}

	if !strings.Contains(reg.CatalogSummary(), "custom-edr-triage") {
		t.Fatalf("CatalogSummary missing created skill")
	}

	// Toggle off -> excluded from enabled list
	if err := reg.Toggle(created.ID, false); err != nil {
		t.Fatalf("Toggle failed: %v", err)
	}
	if strings.Contains(reg.CatalogSummary(), "custom-edr-triage") {
		t.Fatalf("disabled skill should not appear in CatalogSummary")
	}

	if err := reg.Delete(created.ID); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := reg.GetByID(created.ID); err == nil {
		t.Fatalf("expected deleted skill lookup to fail")
	}
}
