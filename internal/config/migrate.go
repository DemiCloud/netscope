package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/DemiCloud/DemiBase"
	"github.com/demicloud/net-scope/internal/scan"
)

// legacyDir is where older versions kept config.toml, state.json and oui.json:
// <userConfigDir>/demicloud/net-scope.
func legacyDir() string {
	d, err := os.UserConfigDir()
	if err != nil || d == "" {
		return ""
	}
	return filepath.Join(d, "demicloud", AppID)
}

// Migrate moves files from the old location to the current folders on first
// run. config.toml is copied (the original stays); state.json and oui.json are
// moved. Existing destination files are never overwritten, and nothing happens
// in portable mode. It returns one line per action taken.
func Migrate() []string {
	return migrate(legacyDir(), Dirs())
}

func migrate(old string, d demibase.Dirs) []string {
	if old == "" || d.Portable {
		return nil
	}
	var done []string
	for _, f := range []struct {
		name, to string
		move     bool
	}{
		{File, d.Config, false},
		{StateFile, d.State, true},
		{scan.OUIFileName, d.Data, true},
	} {
		if f.to == "" {
			continue
		}
		src, dst := filepath.Join(old, f.name), filepath.Join(f.to, f.name)
		if src == dst {
			continue
		}
		if info, err := os.Stat(src); err != nil || !info.Mode().IsRegular() {
			continue
		}
		if _, err := os.Stat(dst); !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		data, err := os.ReadFile(src)
		if err != nil || demibase.WriteFile(dst, data, 0o600) != nil {
			continue
		}
		verb := "copied"
		if f.move {
			_ = os.Remove(src)
			verb = "moved"
		}
		done = append(done, "migrate: "+verb+" "+src+" -> "+dst)
	}
	return done
}
