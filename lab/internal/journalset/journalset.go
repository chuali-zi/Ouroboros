// Package journalset keeps interrupted experiments apart in Markdown reports.
package journalset

import (
	"errors"
	"path/filepath"
)

// PartialFolder recognizes only the two archived prefixes. Local scratch
// paths never become Markdown targets. A report over different start
// attempts would point at the wrong files and must be built separately.
func PartialFolder(study string, paths []string) (string, error) {
	if study != "service" && study != "fit" || len(paths) == 0 {
		return "", errors.New("expected a service or fit journal set")
	}
	set := ""
	for _, name := range paths {
		current := study + "-prefix"
		if filepath.Base(filepath.Dir(name)) == study+"-restart" {
			current = study + "-restart"
		}
		if set != "" && set != current {
			return "", errors.New("report each interrupted run separately")
		}
		set = current
	}
	return set, nil
}
