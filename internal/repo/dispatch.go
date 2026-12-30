package repo

// parseFunc turns the bytes of one lock or manifest file into dependencies.
// The path is the file's absolute location; parsers may read sibling files
// (Cargo.toml next to Cargo.lock, package.json next to package-lock.json) to
// fill in details the lock file alone does not carry.
type parseFunc func(path string, data []byte) ([]Dependency, error)

// parsers maps a lock or manifest file name to its parser. Discovery walks a
// repository and dispatches every file whose base name appears here.
var parsers = map[string]parseFunc{
	// JavaScript / TypeScript
	"package-lock.json": parseNPMPackageLock,
	"yarn.lock":         parseYarnLock,
	"pnpm-lock.yaml":    parsePnpmLock,
	"bun.lock":          parseBunLock,
	// Python
	"poetry.lock":      parsePoetryLock,
	"uv.lock":          parseUvLock,
	"pdm.lock":         parsePdmLock,
	"Pipfile.lock":     parsePipfileLock,
	"requirements.txt": parseRequirementsTxt,
	// Go
	"go.mod": parseGoMod,
	// Rust
	"Cargo.lock": parseCargoLock,
	// Ruby
	"Gemfile.lock": parseGemfileLock,
	// PHP
	"composer.lock": parseComposerLock,
	// .NET
	"packages.lock.json": parsePackagesLockJson,
	// Java
	"gradle.lockfile": parseGradleLockfile,
	"pom.xml":         parsePomXml,
	// Elixir
	"mix.lock": parseMixLock,
	// Swift
	"Package.resolved": parsePackageResolved,
	// Dart / Flutter
	"pubspec.lock": parsePubspecLock,
	// C / C++ (best-effort; OSV has no ecosystem for these)
	"conan.lock": parseConanLock,
	"vcpkg.json": parseVcpkgJson,
}
