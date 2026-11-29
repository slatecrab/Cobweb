package version

import "testing"

func TestGet(t *testing.T) {
	info := Get()
	if info.Name != "Cobweb" {
		t.Fatalf("expected Name Cobweb, got %s", info.Name)
	}
	if info.DisplayName != "Cobweb 蛛网" {
		t.Fatalf("expected DisplayName Cobweb 蛛网, got %s", info.DisplayName)
	}
	if info.Version == "" {
		t.Fatal("expected non-empty Version")
	}
	if info.GoVersion == "" || info.OS == "" || info.Arch == "" {
		t.Fatalf("expected runtime metadata populated, got %+v", info)
	}
}
