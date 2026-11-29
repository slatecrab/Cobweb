package version

import "runtime"

var (
	Name        = "Cobweb"
	DisplayName = "Cobweb 蛛网"
	Version     = "1.1.0"
	GitCommit   = "dev"
	BuildTime   = "unknown"
)

type Info struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Version     string `json:"version"`
	GitCommit   string `json:"git_commit"`
	BuildTime   string `json:"build_time"`
	GoVersion   string `json:"go_version"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
}

func Get() Info {
	return Info{
		Name:        Name,
		DisplayName: DisplayName,
		Version:     Version,
		GitCommit:   GitCommit,
		BuildTime:   BuildTime,
		GoVersion:   runtime.Version(),
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
	}
}
