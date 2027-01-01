package image

import (
	"strings"
)

// parseApkInstalled parses the installed database of an image's apk,
// /lib/apk/db/installed: entries of "key: value" lines, one line per
// attribute. Each entry opens with its "C:" content-checksum line; the
// package name is the "P:" line and the version the "V:" line; the entry's
// other attributes (its file list, checksums, …) belong to it until the
// next "C:" line.
func parseApkInstalled(data string) []Pkg {
	var pkgs []Pkg
	var name, ver string
	flush := func() {
		if name != "" && ver != "" {
			pkgs = append(pkgs, Pkg{
				Source:         "apk",
				Name:           name,
				Version:        apkUpstreamVersion(ver),
				PackageVersion: ver,
				SourceName:     name,
			})
		}
		name, ver = "", ""
	}
	for _, line := range strings.Split(data, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch key {
		case "C":
			flush() // the checksum opens a new entry
		case "P":
			name = val
		case "V":
			ver = val
		}
	}
	flush()
	return pkgs
}

// apkUpstreamVersion reduces an apk version to the upstream form NVD CPE
// ranges are written against: apk appends a package revision, "-rN", to the
// version, and NVD's Alpine data is written against the version without it.
func apkUpstreamVersion(v string) string {
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		suffix := v[i+1:]
		if len(suffix) > 1 && suffix[0] == 'r' {
			if allDigits(suffix[1:]) {
				return v[:i]
			}
		}
	}
	return v
}

// allDigits reports whether s is non-empty and entirely decimal digits.
func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
