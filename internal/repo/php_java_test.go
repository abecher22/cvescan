package repo

import (
	"path/filepath"
	"testing"
)

func TestParseComposerLock(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "composer.json", `{
  "require": {"monolog/monolog": "^2.9"},
  "require-dev": {"phpunit/phpunit": "^10.5"}
}`)
	writeFixture(t, dir, "composer.lock", `{
  "content-hash": "abc",
  "packages": [
    {"name": "monolog/monolog", "version": "2.9.2"}
  ],
  "packages-dev": [
    {"name": "phpunit/phpunit", "version": "10.5.5"}
  ]
}`)

	deps, err := parseLockFile(filepath.Join(dir, "composer.lock"))
	if err != nil {
		t.Fatalf("parseLockFile: %v", err)
	}
	byName := map[string]Dependency{}
	for _, d := range deps {
		byName[d.Name] = d
	}

	mono := byName["monolog/monolog"]
	if mono.Version != "2.9.2" || !mono.Direct || mono.Dev || mono.Ecosystem != EcoPackagist {
		t.Errorf("monolog = %+v", mono)
	}
	pu := byName["phpunit/phpunit"]
	if pu.Version != "10.5.5" || !pu.Direct || !pu.Dev {
		t.Errorf("phpunit should be Direct+Dev: %+v", pu)
	}
}

func TestParseGradleLockfile(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "gradle.lockfile", `# Empty= configuration is skipped
# This is a configuration artifact.
org.apache.commons:commons-lang3:3.13.0=compileClasspath,runtimeClasspath
junit:junit:4.13.2=testCompileClasspath,testRuntimeClasspath
empty=
`)

	deps, err := parseLockFile(filepath.Join(dir, "gradle.lockfile"))
	if err != nil {
		t.Fatalf("parseLockFile: %v", err)
	}
	byName := map[string]Dependency{}
	for _, d := range deps {
		byName[d.Name] = d
	}

	lang := byName["org.apache.commons:commons-lang3"]
	if lang.Version != "3.13.0" || lang.Dev || lang.Ecosystem != EcoMaven {
		t.Errorf("commons-lang3 = %+v", lang)
	}
	junit := byName["junit:junit"]
	if junit.Version != "4.13.2" || !junit.Dev {
		t.Errorf("junit should be Dev (test config): %+v", junit)
	}
	if _, ok := byName["empty"]; ok {
		t.Errorf("empty= line should be skipped: %+v", deps)
	}
}

func TestParsePomXml(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "pom.xml", `<project>
  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-lang3</artifactId>
      <version>3.13.0</version>
    </dependency>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.13.2</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>managed</artifactId>
    </dependency>
  </dependencies>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>ignored</groupId>
        <artifactId>dep</artifactId>
        <version>1.0</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>
`)

	deps, err := parseLockFile(filepath.Join(dir, "pom.xml"))
	if err != nil {
		t.Fatalf("parseLockFile: %v", err)
	}
	byName := map[string]Dependency{}
	for _, d := range deps {
		byName[d.Name] = d
	}

	lang := byName["org.apache.commons:commons-lang3"]
	if lang.Version != "3.13.0" || !lang.Direct || lang.Dev {
		t.Errorf("commons-lang3 = %+v", lang)
	}
	junit := byName["junit:junit"]
	if !junit.Dev {
		t.Errorf("junit (test scope) should be Dev: %+v", junit)
	}
	managed := byName["com.example:managed"]
	if !managed.Unresolved {
		t.Errorf("managed (no version) should be unresolved: %+v", managed)
	}
	if _, ok := byName["ignored:dep"]; ok {
		t.Errorf("dependencyManagement entry should be skipped: %+v", deps)
	}
}
