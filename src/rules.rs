//! What makes an incoming change worth a person's look: paths and file kinds that can run code on
//! the laptop or in CI. Extend `RULES` to flag more; each rule names why its matches matter.

use sha2::{Digest, Sha256};

pub const CLASSIFIER_VERSION: u32 = 2;

pub const EXECUTABLE: &str = "executable file";
pub const BINARY: &str = "binary file";
pub const SUBMODULE: &str = "submodule change";
pub const SYMLINK: &str = "symbolic link";

/// A rule matching sensitive files by basename, parent directory, or whole repository-relative path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub reason: String,
    pub names: Vec<String>,
    pub dirs: Vec<String>,
    pub paths: Vec<String>,
    pub except_paths: Vec<String>,
}

impl Rule {
    #[must_use]
    pub fn matches(&self, path: &str) -> bool {
        if self.except_paths.iter().any(|pat| fnmatchcase(path, pat)) {
            return false;
        }
        let mut parts = path.split('/').collect::<Vec<_>>();
        let name = parts.pop().unwrap_or("");
        self.names.iter().any(|pat| fnmatchcase(name, pat))
            || parts.iter().any(|dir| self.dirs.iter().any(|d| d == dir))
            || self.paths.iter().any(|pat| fnmatchcase(path, pat))
    }
}

/// Static rule definition used for the built-in shared rules.
struct StaticRule {
    reason: &'static str,
    names: &'static [&'static str],
    dirs: &'static [&'static str],
    paths: &'static [&'static str],
}

const STATIC_RULES: &[StaticRule] = &[
    StaticRule {
        reason: "CI configuration",
        dirs: &[
            ".github",
            ".gitlab",
            ".circleci",
            ".buildkite",
            ".woodpecker",
            ".forgejo",
            ".gitea",
            ".azure-pipelines",
        ],
        names: &[
            ".gitlab-ci.yml",
            ".travis.yml",
            "azure-pipelines.yml",
            "Jenkinsfile",
            "bitbucket-pipelines.yml",
            ".drone.yml",
            "appveyor.yml",
            "cloudbuild.yaml",
            "codemagic.yaml",
            ".cirrus.yml",
        ],
        paths: &[],
    },
    StaticRule {
        reason: "Nix expression or lock",
        dirs: &[],
        names: &["*.nix", "flake.lock", "devenv.yaml"],
        paths: &[],
    },
    StaticRule {
        reason: "direnv",
        dirs: &[],
        names: &[".envrc", ".envrc.*"],
        paths: &[],
    },
    StaticRule {
        reason: "package manifest or lockfile",
        dirs: &[".cargo", ".yarn", ".mvn", "gradle", "buildSrc"],
        paths: &["requirements/*.txt", "requirements/*.in"],
        names: &[
            "package.json",
            "package-lock.json",
            "npm-shrinkwrap.json",
            "pnpm-lock.yaml",
            "pnpm-workspace.yaml",
            "yarn.lock",
            ".yarnrc",
            ".yarnrc.yml",
            ".npmrc",
            ".pnpmfile.cjs",
            ".pnp.cjs",
            ".pnp.loader.mjs",
            "bun.lock",
            "bun.lockb",
            "bunfig.toml",
            "deno.json",
            "deno.jsonc",
            "deno.lock",
            "Cargo.toml",
            "Cargo.lock",
            "pyproject.toml",
            "poetry.lock",
            "uv.lock",
            "Pipfile",
            "Pipfile.lock",
            "requirements*.txt",
            "requirements*.in",
            "constraints*.txt",
            "setup.py",
            "setup.cfg",
            "conftest.py",
            "tox.ini",
            "noxfile.py",
            "go.mod",
            "go.sum",
            "go.work",
            "Gemfile",
            "Gemfile.lock",
            "*.gemspec",
            "composer.json",
            "composer.lock",
            "*.csproj",
            "*.fsproj",
            "*.vbproj",
            "*.sln",
            "*.slnx",
            "*.props",
            "*.targets",
            "nuget.config",
            "NuGet.config",
            "global.json",
            "packages.lock.json",
            "dotnet-tools.json",
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            "settings.gradle.kts",
            "gradle-wrapper.properties",
            "gradlew",
            "gradlew.bat",
            "mvnw",
            "mvnw.cmd",
            "mix.exs",
            "mix.lock",
            "pubspec.yaml",
            "pubspec.lock",
            "Package.swift",
            "Package.resolved",
            "vcpkg.json",
            "conanfile.*",
            "rust-toolchain",
            "rust-toolchain.toml",
            ".tool-versions",
            ".mise.toml",
            "mise.toml",
        ],
    },
    StaticRule {
        reason: "build script",
        dirs: &[],
        paths: &[],
        names: &[
            "Makefile",
            "makefile",
            "GNUmakefile",
            "*.mk",
            "justfile",
            "Justfile",
            ".justfile",
            "CMakeLists.txt",
            "*.cmake",
            "CMakePresets.json",
            "meson.build",
            "build.rs",
            "build.sh",
            "Taskfile.yml",
            "Taskfile.yaml",
            "Rakefile",
            "SConstruct",
            "BUILD",
            "BUILD.bazel",
            "WORKSPACE",
            "MODULE.bazel",
            "*.bzl",
            ".bazelrc",
            "Dockerfile",
            "*.Dockerfile",
            "Containerfile",
            "docker-compose*.yml",
            "docker-compose*.yaml",
            "compose.yml",
            "compose.yaml",
            "Earthfile",
            "Directory.Build.*",
            "Directory.Packages.props",
            "eslint.config.*",
            ".eslintrc.*",
            "vite.config.*",
            "vitest.config.*",
            "jest.config.*",
            "babel.config.*",
            ".babelrc.js",
            ".babelrc.cjs",
            "prettier.config.*",
            ".prettierrc.js",
            ".prettierrc.cjs",
            ".prettierrc.mjs",
            "postcss.config.*",
            "webpack.config.*",
            "rollup.config.*",
            "next.config.*",
            "nuxt.config.*",
            "svelte.config.*",
            "astro.config.*",
            "tailwind.config.*",
        ],
    },
    StaticRule {
        reason: "git hooks or attributes",
        dirs: &[".husky", ".githooks", ".git-hooks", ".lefthook"],
        paths: &[],
        names: &[
            "lefthook.yml",
            "lefthook.yaml",
            ".lefthook.yml",
            ".lefthook.yaml",
            "lefthook-local.yml",
            ".pre-commit-config.yaml",
            ".pre-commit-hooks.yaml",
            ".simple-git-hooks.json",
            ".simple-git-hooks.js",
            "simple-git-hooks.json",
            ".gitattributes",
            ".lfsconfig",
        ],
    },
    StaticRule {
        reason: "submodule list",
        dirs: &[],
        paths: &[],
        names: &[".gitmodules"],
    },
    StaticRule {
        reason: "editor tasks or settings",
        dirs: &[".vscode", ".idea", ".zed", ".devcontainer", ".fleet"],
        paths: &[],
        names: &[
            "*.code-workspace",
            ".nvim.lua",
            ".nvimrc",
            ".exrc",
            ".lazy.lua",
            ".dir-locals.el",
        ],
    },
    StaticRule {
        reason: "coding-agent configuration",
        dirs: &[
            ".claude",
            ".codex",
            ".cursor",
            ".gemini",
            ".opencode",
            ".t3",
        ],
        paths: &[],
        names: &[
            ".mcp.json",
            "CLAUDE.md",
            "CLAUDE.local.md",
            "AGENTS.md",
            "GEMINI.md",
            "opencode.json",
            "opencode.jsonc",
            ".cursorrules",
        ],
    },
];

/// Returns all shared default rules.
#[must_use]
pub fn default_rules() -> Vec<Rule> {
    STATIC_RULES
        .iter()
        .map(|r| Rule {
            reason: r.reason.to_owned(),
            names: r.names.iter().map(|s| (*s).to_owned()).collect(),
            dirs: r.dirs.iter().map(|s| (*s).to_owned()).collect(),
            paths: r.paths.iter().map(|s| (*s).to_owned()).collect(),
            except_paths: Vec::new(),
        })
        .collect()
}

/// Builds a rule for one repository's own sensitive paths with optional routine exemptions.
#[must_use]
pub fn repository_rule(paths: &[String], routine: &[String], reason: &str) -> Rule {
    Rule {
        reason: reason.to_owned(),
        names: Vec::new(),
        dirs: Vec::new(),
        paths: paths.to_vec(),
        except_paths: routine.to_vec(),
    }
}

/// Returns every matching rule reason for a repository-relative path.
#[must_use]
pub fn path_reasons(path: &str, rules: &[Rule]) -> Vec<String> {
    rules
        .iter()
        .filter(|rule| rule.matches(path))
        .map(|rule| rule.reason.clone())
        .collect()
}

/// Reasons from a raw diff line's file modes: submodules, symbolic links, and executables.
#[must_use]
pub fn mode_reasons(old_mode: &str, new_mode: &str, status: &str) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    if old_mode == "160000" || new_mode == "160000" {
        reasons.push(SUBMODULE);
    }
    if status != "D" && new_mode == "120000" {
        reasons.push(SYMLINK);
    }
    if status != "D" && new_mode == "100755" {
        reasons.push(EXECUTABLE);
    }
    reasons
}

/// Changes whenever the rules or classifier code change, invalidating cached `flags.json`.
#[must_use]
pub fn classifier_fingerprint(rules: &[Rule]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("v{CLASSIFIER_VERSION}\0").as_bytes());
    for rule in rules {
        hasher.update(rule.reason.as_bytes());
        hasher.update(b"\x1f");
        for list in [&rule.names, &rule.dirs, &rule.paths, &rule.except_paths] {
            for item in list {
                hasher.update(item.as_bytes());
                hasher.update(b"\x1e");
            }
            hasher.update(b"\x1f");
        }
        hasher.update(b"\0");
    }
    hasher.update(b"\0");
    hasher.update(include_str!("rules.rs").as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Case-sensitive shell-style glob matcher matching Python's `fnmatch.fnmatchcase` semantics:
/// `*` matches any sequence (including `/`), `?` matches any single Unicode scalar, `[seq]` /
/// `[!seq]` matches character classes (with `-` ranges and literal `]` right after `[` or `[!`).
#[must_use]
pub fn fnmatchcase(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    fnmatch_slice(&t, &p)
}

fn fnmatch_slice(text: &[char], pat: &[char]) -> bool {
    let mut text_idx = 0;
    let mut pat_idx = 0;
    let mut star_pat: Option<usize> = None;
    let mut star_text = 0;

    while text_idx < text.len() {
        if pat_idx < pat.len() {
            match pat[pat_idx] {
                '*' => {
                    while pat_idx < pat.len() && pat[pat_idx] == '*' {
                        pat_idx += 1;
                    }
                    star_pat = Some(pat_idx);
                    star_text = text_idx;
                    continue;
                }
                '?' => {
                    pat_idx += 1;
                    text_idx += 1;
                    continue;
                }
                '[' => {
                    if let Some((matched, next_pat)) =
                        match_char_class(text[text_idx], pat, pat_idx)
                    {
                        if matched {
                            pat_idx = next_pat;
                            text_idx += 1;
                            continue;
                        }
                    } else if text[text_idx] == '[' {
                        // Unclosed '[' is treated as a literal '[' in Python fnmatch.
                        pat_idx += 1;
                        text_idx += 1;
                        continue;
                    }
                }
                ch if ch == text[text_idx] => {
                    pat_idx += 1;
                    text_idx += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(sp) = star_pat {
            star_text += 1;
            text_idx = star_text;
            pat_idx = sp;
        } else {
            return false;
        }
    }

    while pat_idx < pat.len() && pat[pat_idx] == '*' {
        pat_idx += 1;
    }
    pat_idx == pat.len()
}

/// Attempts to parse a `[...]` class starting at `p[start] == '['`.
/// Returns `None` if there is no closing `]`, or `Some((matched, index_after_closing_bracket))`.
fn match_char_class(ch: char, p: &[char], start: usize) -> Option<(bool, usize)> {
    let mut i = start + 1;
    if i >= p.len() {
        return None;
    }
    let negate = p[i] == '!';
    if negate {
        i += 1;
    }
    let class_start = i;
    // A ']' immediately after '[' or '[!' is literal.
    if i < p.len() && p[i] == ']' {
        i += 1;
    }
    while i < p.len() && p[i] != ']' {
        i += 1;
    }
    if i >= p.len() {
        return None;
    }
    let body = &p[class_start..i];
    let mut matched = false;
    let mut j = 0;
    while j < body.len() {
        if j + 2 < body.len() && body[j + 1] == '-' {
            let lo = body[j];
            let hi = body[j + 2];
            if lo <= ch && ch <= hi {
                matched = true;
            }
            j += 3;
        } else {
            if body[j] == ch {
                matched = true;
            }
            j += 1;
        }
    }
    Some((if negate { !matched } else { matched }, i + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnmatchcase_semantics() {
        assert!(fnmatchcase("foo/bar.nix", "*.nix"));
        assert!(fnmatchcase("requirements/dev.txt", "requirements/*.txt"));
        assert!(fnmatchcase("a/b/c", "*"));
        assert!(!fnmatchcase("Makefile", "makefile"));
        assert!(fnmatchcase("a1", "a[0-9]"));
        assert!(!fnmatchcase("a1", "a[!0-9]"));
        assert!(fnmatchcase("a]", "a[]]"));
        assert!(fnmatchcase("a[b", "a[b"));
        assert!(fnmatchcase("eslint.config.mjs", "eslint.config.*"));
    }

    #[test]
    fn default_rules_flag_expected_files() {
        let rules = default_rules();
        assert_eq!(path_reasons("src/main.rs", &rules), Vec::<String>::new());
        assert_eq!(
            path_reasons(".github/workflows/ci.yml", &rules),
            vec!["CI configuration"]
        );
        assert_eq!(
            path_reasons("modules/home/a.nix", &rules),
            vec!["Nix expression or lock"]
        );
        assert_eq!(
            path_reasons(".cargo/config.toml", &rules),
            vec!["package manifest or lockfile"]
        );
        assert_eq!(
            path_reasons("requirements/dev.txt", &rules),
            vec!["package manifest or lockfile"]
        );
        assert_eq!(
            path_reasons("eslint.config.js", &rules),
            vec!["build script"]
        );
        assert_eq!(
            path_reasons("devenv.yaml", &rules),
            vec!["Nix expression or lock"]
        );
    }

    #[test]
    fn repository_rule_respects_routine_exceptions() {
        let rule = repository_rule(
            &["*".to_owned()],
            &["pkgs/agent-cli-pins.json".to_owned()],
            "applied by nixos-rebuild switch",
        );
        assert!(!rule.matches("pkgs/agent-cli-pins.json"));
        assert!(rule.matches("modules/home/fetch-guard.nix"));
    }

    #[test]
    fn mode_reasons_check() {
        assert_eq!(mode_reasons("100644", "100755", "M"), vec![EXECUTABLE]);
        assert!(mode_reasons("100755", "000000", "D").is_empty());
        assert_eq!(mode_reasons("000000", "120000", "A"), vec![SYMLINK]);
        assert_eq!(mode_reasons("160000", "000000", "D"), vec![SUBMODULE]);
    }
}
