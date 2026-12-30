package repo

import (
	"path/filepath"
	"testing"
)

func TestParsePackagesLockJson(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "packages.lock.json", `{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Newtonsoft.Json": {
        "type": "Direct",
        "requested": "[13.0.3, )",
        "resolved": "13.0.3",
        "contentHash": "abc"
      },
      "Serilog": {
        "type": "Transitive",
        "resolved": "3.1.1",
        "contentHash": "def"
      },
      "Example.Unpinned": {
        "type": "Direct",
        "requested": "[1.0.0, )"
      }
    },
    "net9.0": {
      "Newtonsoft.Json": {
        "type": "Direct",
        "resolved": "13.0.3",
        "contentHash": "abc"
      }
    }
  }
}`)

	deps, err := parseLockFile(filepath.Join(dir, "packages.lock.json"))
	if err != nil {
		t.Fatalf("parseLockFile: %v", err)
	}

	// Newtonsoft.Json is pinned under two frameworks with the same version;
	// the parser reports both and discovery collapses them.
	var newton []Dependency
	var serilog, unpinned []Dependency
	for _, d := range deps {
		switch d.Name {
		case "Newtonsoft.Json":
			newton = append(newton, d)
		case "Serilog":
			serilog = append(serilog, d)
		case "Example.Unpinned":
			unpinned = append(unpinned, d)
		}
	}

	if len(newton) != 2 {
		t.Errorf("Newtonsoft.Json should appear once per framework (2), got %d: %+v", len(newton), deps)
	}
	for _, d := range newton {
		if d.Version != "13.0.3" || !d.Direct || d.Dev || d.Ecosystem != EcoNuGet {
			t.Errorf("Newtonsoft.Json = %+v", d)
		}
		if !d.Queryable() {
			t.Errorf("Newtonsoft.Json should be queryable: %+v", d)
		}
	}
	if len(serilog) != 1 {
		t.Fatalf("expected one Serilog, got %+v", deps)
	}
	if serilog[0].Version != "3.1.1" || serilog[0].Direct {
		t.Errorf("Serilog (transitive) = %+v", serilog[0])
	}
	if len(unpinned) != 1 {
		t.Fatalf("expected one Example.Unpinned, got %+v", deps)
	}
	if !unpinned[0].Unresolved || unpinned[0].Reason == "" {
		t.Errorf("Example.Unpinned should be unresolved with a reason: %+v", unpinned[0])
	}
	if unpinned[0].Queryable() {
		t.Errorf("unresolved dep must not be queryable: %+v", unpinned[0])
	}
}
