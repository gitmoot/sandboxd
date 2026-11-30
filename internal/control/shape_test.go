package control

import (
	"context"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gitmoot/sandboxd/internal/vm"
)

// shapedBase registers the e2b base image twice: as the daemon's shape and
// as a smaller template of its own (the tandem-chromium-small case).
var shapedBase = map[string]Template{
	"sandboxd-base":  {Image: "linux-arm64-envd", Profile: ProfileE2B, Aliases: []string{"base"}, EnvdVersion: "0.2.4"},
	"sandboxd-small": {Image: "linux-arm64-envd", Profile: ProfileE2B, EnvdVersion: "0.2.4", CPUs: 1, MemoryMiB: 256},
	"strict-big":     {Image: "linux-arm64", MemoryMiB: 1024},
}

func TestParseTemplateShape(t *testing.T) {
	_, template, err := ParseTemplate("id=s,image=img,profile=e2b,envd-version=0.9.0,cpus=1,memory-mib=2048", "")
	if err != nil || template.CPUs != 1 || template.MemoryMiB != 2048 {
		t.Fatalf("parsed %+v %v", template, err)
	}
	if _, memoryOnly, err := ParseTemplate("id=s,image=img,memory-mib=4096", ""); err != nil || memoryOnly.CPUs != 0 || memoryOnly.MemoryMiB != 4096 {
		t.Fatalf("memory only: %+v %v", memoryOnly, err)
	}
	for _, spec := range []string{
		"id=s,image=img,cpus=0",
		"id=s,image=img,cpus=-1",
		"id=s,image=img,cpus=01",
		"id=s,image=img,cpus=1.5",
		"id=s,image=img,memory-mib=2G",
		"id=s,image=img,memory-mib=",
		"id=s,image=img,cpus=1,cpus=2",
		"id=s,image=img,memory-mib=99999999999",
	} {
		if _, _, err := ParseTemplate(spec, ""); err == nil {
			t.Errorf("%s: accepted", spec)
		}
	}
}

// The template's own shape reaches the driver, the ledger row and the
// sandbox description; other templates keep the daemon's -cpus/-memory-mib,
// and an unset field is the daemon's.
func TestTemplateShapeReachesDriverAndDescription(t *testing.T) {
	driver := &specDriver{fakeDriver: &fakeDriver{instances: map[string]vm.Instance{}}}
	s := openAt(t, filepath.Join(t.TempDir(), "ledger.sqlite"), driver, mixedConfig(shapedBase, 4))
	small := createE2B(t, s, map[string]any{"templateID": "sandboxd-small"})
	createE2B(t, s, map[string]any{"templateID": "base"})
	strict := createBody("job-A", 1)
	strict["templateID"] = "strict-big"
	if got := request(t, s, http.MethodPost, "/sandboxes", strict); got.Code != http.StatusCreated {
		t.Fatalf("strict create: %d %s", got.Code, got.Body.String())
	}
	var shapes []vm.Shape
	for _, spec := range driver.recorded() {
		shapes = append(shapes, vm.Shape{CPUs: spec.CPUs, MemoryMiB: spec.MemoryMiB})
	}
	if want := []vm.Shape{{CPUs: 1, MemoryMiB: 256}, {CPUs: 2, MemoryMiB: 512}, {CPUs: 2, MemoryMiB: 1024}}; !slices.Equal(shapes, want) {
		t.Fatalf("driver shapes %v, want %v", shapes, want)
	}
	row, err := s.ledger.Get(context.Background(), small.ID)
	if err != nil || row.CPUs != 1 || row.MemoryMiB != 256 {
		t.Fatalf("row %+v %v", row, err)
	}
	got := request(t, s, http.MethodGet, "/sandboxes/"+small.ID, nil)
	described := decodeBody[sandbox](t, got.Body)
	if got.Code != http.StatusOK || described.CPUCount != 1 || described.MemoryMB != 256 {
		t.Fatalf("described %d %+v", got.Code, described)
	}
}

// A shaped template runs on the gateway's local worker or nowhere, however
// much room an enrolled worker declaring it has; capacity counts only the
// local worker for it and reports its shape.
func TestShapedTemplateOnlyOnLocalWorker(t *testing.T) {
	remote := newFakeWorker(t, "arm-1", "arm64", map[string]string{"sandboxd-small": "linux-arm64-envd", "sandboxd-base": "linux-arm64-envd"}, 4)
	driver := &specDriver{fakeDriver: &fakeDriver{instances: map[string]vm.Instance{}}}
	cfg := mixedConfig(shapedBase, 1)
	cfg.Arch = "arm64"
	cfg.Workers = []Remote{{ID: remote.id, Member: remote.client}}
	s := openAt(t, filepath.Join(t.TempDir(), "ledger.sqlite"), driver, cfg)
	body := map[string]any{"templateID": "sandboxd-small"}
	sandbox := createE2B(t, s, body)
	if row, err := s.ledger.Get(context.Background(), sandbox.ID); err != nil || row.WorkerID != "mac-local" {
		t.Fatalf("shaped sandbox placed on %q (%v)", row.WorkerID, err)
	}
	got := request(t, s, http.MethodPost, "/v2/sandboxes", body)
	if got.Code != http.StatusConflict {
		t.Fatalf("local full: %d %s", got.Code, got.Body.String())
	}
	if n := remote.driver.count(); n != 0 {
		t.Fatalf("remote worker ran %d VMs", n)
	}
	// The plain template still goes to the enrolled worker.
	createE2B(t, s, map[string]any{"templateID": "base"})
	if n := remote.driver.count(); n != 1 {
		t.Fatalf("plain template: remote ran %d VMs", n)
	}
	capacity := readCapacity(t, s)
	templates := map[string]templateCapacity{}
	for _, entry := range capacity.Templates {
		templates[entry.TemplateID] = entry
	}
	if entry, ok := templates["sandboxd-small"]; !ok || entry.TotalSlots != 1 || entry.FreeSlots != 0 || entry.CPUs != 1 || entry.MemoryMiB != 256 {
		t.Fatalf("shaped template capacity %+v (listed %v)", entry, ok)
	}
	if entry, ok := templates["sandboxd-base"]; !ok || entry.TotalSlots != 5 || entry.FreeSlots != 3 || entry.CPUs != 0 || entry.MemoryMiB != 0 {
		t.Fatalf("plain template capacity %+v (listed %v)", entry, ok)
	}
	// The enrolled worker reports the shaped template as refused, not served.
	i := slices.IndexFunc(capacity.Workers, func(w workerCapacity) bool { return w.WorkerID == remote.id })
	if i < 0 {
		t.Fatalf("remote worker missing from capacity %+v", capacity.Workers)
	}
	if worker := capacity.Workers[i]; slices.Contains(worker.Templates, "sandboxd-small") ||
		worker.RefusedTemplates["sandboxd-small"] == "" || !slices.Contains(worker.Templates, "sandboxd-base") {
		t.Fatalf("remote worker capacity %+v", worker)
	}
}

// A shape only the local worker can serve needs an image for it, and the
// primary template always runs at -cpus/-memory-mib: both are refused,
// never silently served at the daemon's shape.
func TestOpenRefusesUnservableTemplateShape(t *testing.T) {
	for name, templates := range map[string]map[string]Template{
		"no image": {"remote-only": {Arch: "arm64", CPUs: 1}},
		"primary":  {"review-arm64": {Image: "linux-arm64", CPUs: 1, MemoryMiB: 2048}},
	} {
		cfg := mixedConfig(templates, 1)
		if err := ValidateTemplateShapes(cfg.TemplateID, cfg.Templates); err == nil {
			t.Errorf("%s: validated", name)
		}
		driver := &specDriver{fakeDriver: &fakeDriver{instances: map[string]vm.Instance{}}}
		if s, err := Open(context.Background(), filepath.Join(t.TempDir(), "ledger.sqlite"), driver, cfg); err == nil || !strings.Contains(err.Error(), "VM shape") {
			if s != nil {
				_ = s.Close()
			}
			t.Fatalf("%s: opened: %v", name, err)
		}
	}
}

func TestTemplateShapes(t *testing.T) {
	templates := map[string]Template{
		"a":        {Image: "i", CPUs: 1, MemoryMiB: 2048},
		"b":        {Image: "i", CPUs: 1, MemoryMiB: 2048}, // same shape once
		"c":        {Image: "i", MemoryMiB: 4096},          // cpus from the daemon
		"d":        {Image: "i", CPUs: 2, MemoryMiB: 6144}, // the daemon's own, still checked
		"e":        {Image: "i"},
		"no-image": {Arch: "arm64", CPUs: 4},
	}
	got := TemplateShapes(2, 6144, templates)
	if want := []vm.Shape{{CPUs: 1, MemoryMiB: 2048}, {CPUs: 2, MemoryMiB: 4096}, {CPUs: 2, MemoryMiB: 6144}}; !slices.Equal(got, want) {
		t.Fatalf("shapes %v, want %v", got, want)
	}
}
