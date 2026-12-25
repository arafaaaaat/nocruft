use crate::core::{ScanCategory, ScanNode, absolute_lexical_path};
use crate::fs_guard::measure_path;
use crate::scanners::{ScanContext, wrap_group};
use std::fs;
use std::path::{Path, PathBuf};

struct ProjectRule {
    ecosystem: &'static str,
    markers: &'static [&'static str],
    artifacts: &'static [&'static str],
}

/// Exact project marker -> artifact directory table extracted from `ProjectArtifactsScanning.framework`.
const PROJECT_RULES: &[ProjectRule] = &[
    ProjectRule {
        ecosystem: "Rust",
        markers: &["Cargo.toml"],
        artifacts: &["target"],
    },
    ProjectRule {
        ecosystem: "Node.js",
        markers: &[
            "package.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "pnpm-workspace.yaml",
            "bun.lock",
            "bun.lockb",
            "lerna.json",
            "nx.json",
            "rush.json",
            "turbo.json",
        ],
        artifacts: &[
            "node_modules",
            ".next",
            ".nuxt",
            ".output",
            ".turbo",
            ".parcel-cache",
            ".vite",
            ".swc",
            ".rollup.cache",
            ".svelte-kit",
            ".astro",
            ".expo",
            ".docusaurus",
            ".angular",
            ".wireit",
            ".vitepress",
            ".yarn/cache",
        ],
    },
    ProjectRule {
        ecosystem: "Swift",
        markers: &["Package.swift"],
        artifacts: &[".build", ".swiftpm"],
    },
    ProjectRule {
        ecosystem: "Python",
        markers: &[
            "pyproject.toml",
            "requirements.txt",
            "setup.py",
            "setup.cfg",
            "Pipfile.lock",
            "poetry.lock",
            "uv.lock",
            "environment.yml",
        ],
        artifacts: &[
            ".venv",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            ".tox",
            ".nox",
            ".pdm-build",
            ".pyre",
            ".pytype",
            ".eggs",
        ],
    },
    ProjectRule {
        ecosystem: "Java/Kotlin",
        markers: &[
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            "settings.gradle.kts",
            "pom.xml",
            "build.sbt",
        ],
        artifacts: &[".gradle", "build", ".kotlin", "target", ".bloop", ".metals"],
    },
    ProjectRule {
        ecosystem: "Dart/Flutter",
        markers: &["pubspec.yaml"],
        artifacts: &[".dart_tool", "build"],
    },
    ProjectRule {
        ecosystem: "Zig",
        markers: &["build.zig", "build.zig.zon"],
        artifacts: &[".zig-cache"],
    },
    ProjectRule {
        ecosystem: "C/C++",
        markers: &[
            "CMakeLists.txt",
            "meson.build",
            "Makefile.am",
            "configure.ac",
        ],
        artifacts: &[
            "cmake-build-debug",
            "cmake-build-release",
            "cmake-build-relwithdebinfo",
            "cmake-build-minsizerel",
            "build",
            ".cxx",
            ".ccls-cache",
            "autom4te.cache",
        ],
    },
    ProjectRule {
        ecosystem: "Deno",
        markers: &["deno.json", "deno.lock"],
        artifacts: &["node_modules"],
    },
    ProjectRule {
        ecosystem: "Haskell",
        markers: &["stack.yaml"],
        artifacts: &[".stack-work"],
    },
    ProjectRule {
        ecosystem: "PHP",
        markers: &["composer.json"],
        artifacts: &["vendor"],
    },
    ProjectRule {
        ecosystem: "Xcode",
        markers: &["*.xcodeproj", "*.xcworkspace"],
        artifacts: &["DerivedData", "build"],
    },
    ProjectRule {
        ecosystem: "Carthage",
        markers: &["Cartfile.resolved"],
        artifacts: &["Carthage/Build"],
    },
    ProjectRule {
        ecosystem: "Go",
        markers: &["go.mod"],
        artifacts: &["vendor"],
    },
];

/// Scans `root` (or default developer workspace roots) for rebuildable project artifacts (`nocruft purge`).
pub fn scan_project_artifacts(ctx: &ScanContext, custom_root: Option<&Path>) -> Option<ScanNode> {
    let roots: Vec<PathBuf> = if let Some(r) = custom_root {
        vec![absolute_lexical_path(r)]
    } else {
        default_developer_roots(&ctx.home)
            .into_iter()
            .map(|r| absolute_lexical_path(&r))
            .collect()
    };

    let mut nodes = Vec::new();
    let mut matched_arts = std::collections::HashSet::new();
    for root in roots {
        if !root.exists() {
            continue;
        }
        walk_projects(ctx, &root, 0, 8, &mut matched_arts, &mut nodes);
    }

    nodes.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    wrap_group(
        ScanCategory::ProjectArtifacts,
        "project_artifacts",
        "Project Build Artifacts",
        nodes,
    )
}

fn default_developer_roots(home: &Path) -> Vec<PathBuf> {
    [
        "Developer",
        "Projects",
        "Code",
        "src",
        "workspace",
        "Desktop",
        "Documents",
    ]
    .into_iter()
    .map(|d| home.join(d))
    .filter(|p| p.exists())
    .collect()
}

/// Re-validates a project artifact path immediately before removal
/// (`SafeArtifactValidator` upstream): the parent project must still exist,
/// the artifact must be the expected top-level artifact directory (not a
/// symlink, not inside `Library`/`CloudStorage`/`.git`), and the path must not
/// have been replaced by a symlink since the scan.
fn has_forbidden_component(path: &Path) -> bool {
    path.components().any(|c| {
        let low = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        matches!(low.as_str(), ".git" | ".trash" | "cloudstorage")
    })
}

fn path_eq_or_under_icase(path: &Path, root: &Path) -> bool {
    crate::fs_guard::path_eq_or_under_icase(path, root)
}

fn is_any_user_library(norm_abs: &Path) -> bool {
    let mut comps = norm_abs.components();
    if matches!(comps.next(), Some(std::path::Component::RootDir))
        && let Some(first) = comps.next()
    {
        let first_low = first.as_os_str().to_string_lossy().to_ascii_lowercase();
        if first_low == "users"
            && comps.next().is_some()
            && comps.next().is_some_and(|c| {
                c.as_os_str()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("Library")
            })
        {
            return true;
        }
    }
    path_eq_or_under_icase(norm_abs, Path::new("/private/var/root/Library"))
}

pub fn validate_artifact(artifact_path: &Path, home: &Path) -> std::result::Result<(), String> {
    crate::fs_guard::ensure_no_symlink_chain(artifact_path).map_err(|e| e.to_string())?;
    let meta = std::fs::symlink_metadata(artifact_path)
        .map_err(|e| format!("artifact no longer exists: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("artifact replaced by a symlink".into());
    }
    if !meta.is_dir() {
        return Err("artifact is no longer a directory".into());
    }
    let name = artifact_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let name_low = name.to_ascii_lowercase();
    let art_abs = crate::fs_guard::normalize_macos_aliases(&absolute_lexical_path(artifact_path));
    if matches!(name_low.as_str(), ".git" | ".trash" | "library" | "cloudstorage")
        || has_forbidden_component(&art_abs)
    {
        return Err(format!("refused forbidden artifact directory '{name}'"));
    }
    let Some(parent) = artifact_path.parent() else {
        return Err("artifact has no parent project directory".into());
    };
    let parent_abs = crate::fs_guard::normalize_macos_aliases(&absolute_lexical_path(parent));
    let home_abs = crate::fs_guard::normalize_macos_aliases(&absolute_lexical_path(home));
    let lib = home_abs.join("Library");
    let trash = home_abs.join(".Trash");
    if path_eq_or_under_icase(&parent_abs, &lib)
        || path_eq_or_under_icase(&parent_abs, Path::new("/Library"))
        || path_eq_or_under_icase(&art_abs, Path::new("/Library"))
        || path_eq_or_under_icase(&parent_abs, &trash)
        || is_any_user_library(&parent_abs)
        || is_any_user_library(&art_abs)
    {
        return Err("artifact is inside a protected library or trash path".into());
    }
    if !parent_abs.is_dir() {
        return Err("parent project directory no longer exists".into());
    }
    Ok(())
}

fn is_forbidden_dir(home: &Path, dir: &Path) -> bool {
    let home = crate::fs_guard::normalize_macos_aliases(&absolute_lexical_path(home));
    let dir = crate::fs_guard::normalize_macos_aliases(&absolute_lexical_path(dir));
    let lib = home.join("Library");
    let trash = home.join(".Trash");
    if path_eq_or_under_icase(&dir, &lib)
        || path_eq_or_under_icase(&dir, &trash)
        || path_eq_or_under_icase(&dir, Path::new("/Library"))
        || is_any_user_library(&dir)
    {
        return true;
    }
    has_forbidden_component(&dir)
}

fn walk_projects(
    ctx: &ScanContext,
    dir: &Path,
    depth: usize,
    max_depth: usize,
    matched_arts: &mut std::collections::HashSet<PathBuf>,
    out: &mut Vec<ScanNode>,
) {
    if ctx.cancel.is_cancelled()
        || depth > max_depth
        || is_forbidden_dir(&ctx.home, dir)
        || matched_arts.contains(dir)
    {
        return;
    }
    if ctx.is_skipped(dir, "project_artifacts") {
        return;
    }

    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut entry_names = Vec::new();
    let mut subdirs = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        let path = ent.path();
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.is_dir()
            && !meta.file_type().is_symlink()
        {
            subdirs.push(path);
        }
        entry_names.push(name);
    }

    // Match ecosystems for this directory
    let mut matched_artifacts: Vec<(&'static str, &str)> = Vec::new();
    for rule in PROJECT_RULES {
        let marker_hit = rule.markers.iter().any(|m| {
            if let Some(suffix) = m.strip_prefix('*') {
                entry_names.iter().any(|e| e.ends_with(suffix))
            } else {
                entry_names.iter().any(|e| e == m)
            }
        });
        if marker_hit {
            for art in rule.artifacts {
                let hit = if art.contains('/') {
                    let cand = dir.join(art);
                    fs::symlink_metadata(&cand)
                        .map(|m| m.is_dir() && !m.file_type().is_symlink())
                        .unwrap_or(false)
                } else {
                    entry_names.iter().any(|e| e == art)
                };
                if hit {
                    matched_artifacts.push((rule.ecosystem, art));
                }
            }
        }
    }

    // .NET csproj/fsproj/vbproj check (`.*\.(cs|fs|vb)proj$`)
    if entry_names
        .iter()
        .any(|e| e.ends_with(".csproj") || e.ends_with(".fsproj") || e.ends_with(".vbproj"))
    {
        for art in ["bin", "obj"] {
            if entry_names.iter().any(|e| e == art) {
                matched_artifacts.push((".NET", art));
            }
        }
    }

    // Terraform standalone directory
    if entry_names.iter().any(|e| e == ".terraform") {
        matched_artifacts.push(("Terraform", ".terraform"));
    }

    let project_name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("project")
        .to_string();

    let mut seen_art = std::collections::HashSet::new();
    for (eco, art_name) in matched_artifacts {
        if !seen_art.insert(art_name) {
            continue;
        }
        let art_path = dir.join(art_name);
        if matched_arts.contains(&art_path) {
            continue;
        }
        let is_real_dir = fs::symlink_metadata(&art_path)
            .map(|m| m.is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false);
        if !is_real_dir
            || crate::fs_guard::ensure_no_symlink_chain(&art_path).is_err()
            || ctx.is_skipped(&art_path, "project_artifacts")
        {
            continue;
        }
        let sz = measure_path(&art_path, &ctx.cancel).physical_bytes;
        if sz == 0 {
            continue;
        }
        let risky = matches!(art_name, "vendor" | "build" | "bin" | "obj");
        let mut node = ScanNode::leaf(
            ScanCategory::ProjectArtifacts,
            "project_artifacts",
            format!("{project_name}/{art_name} [{eco}]"),
            art_path.clone(),
            sz,
            !risky,
        );
        if risky {
            node.removal_action = crate::core::RemovalAction::MoveToTrash;
        }
        node.app_name = Some(eco.to_string());
        out.push(node);
        matched_arts.insert(art_path.clone());
        subdirs.retain(|s| !s.starts_with(&art_path));
    }

    for sub in subdirs {
        walk_projects(ctx, &sub, depth + 1, max_depth, matched_arts, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kb::IgnoreMatcher;
    use tempfile::tempdir;

    #[test]
    fn detects_rust_and_node_artifacts_and_skips_git() {
        let dir = tempdir().unwrap();
        let proj = dir.path().join("Code/demo");
        fs::create_dir_all(proj.join("target/debug")).unwrap();
        fs::write(proj.join("Cargo.toml"), b"[package]\nname=\"demo\"\n").unwrap();
        fs::write(proj.join("target/debug/bin"), vec![7u8; 4096]).unwrap();

        fs::create_dir_all(proj.join("node_modules/pkg")).unwrap();
        fs::write(proj.join("package.json"), b"{}").unwrap();
        fs::write(proj.join("node_modules/pkg/a.js"), vec![8u8; 4096]).unwrap();

        // Ignored via .git protection
        fs::create_dir_all(proj.join(".git/objects")).unwrap();
        fs::write(proj.join(".git/objects/blob"), b"abc").unwrap();

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let group = scan_project_artifacts(&ctx, Some(&dir.path().join("Code"))).unwrap();
        assert_eq!(group.children.len(), 2);
        let titles: Vec<_> = group.children.iter().map(|c| c.title.as_str()).collect();
        assert!(titles.iter().any(|t| t.contains("target [Rust]")));
        assert!(titles.iter().any(|t| t.contains("node_modules [Node.js]")));
    }

    #[test]
    fn refuses_custom_root_and_artifact_inside_library() {
        let dir = tempdir().unwrap();
        let proj = dir.path().join("Library/Application Support/Demo");
        fs::create_dir_all(proj.join("target/debug")).unwrap();
        fs::write(proj.join("Cargo.toml"), b"[package]\nname=\"demo\"\n").unwrap();
        fs::write(proj.join("target/debug/bin"), vec![7u8; 4096]).unwrap();

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let lib_root = dir.path().join("Library/Application Support");
        assert!(scan_project_artifacts(&ctx, Some(&lib_root)).is_none());
        let artifact = proj.join("target");
        assert!(validate_artifact(&artifact, dir.path()).is_err());
        assert!(validate_artifact(&artifact, Path::new("/Users/someone-else")).is_ok());

        let trash_proj = dir.path().join(".Trash/old_proj");
        fs::create_dir_all(trash_proj.join("node_modules")).unwrap();
        assert!(is_forbidden_dir(dir.path(), &trash_proj));
        assert!(validate_artifact(&trash_proj.join("node_modules"), dir.path()).is_err());

        let cloud_proj = dir.path().join("CloudStorage/Drive/proj");
        fs::create_dir_all(cloud_proj.join("node_modules")).unwrap();
        assert!(is_forbidden_dir(dir.path(), &cloud_proj));
        assert!(validate_artifact(&cloud_proj.join("node_modules"), dir.path()).is_err());

        assert!(is_forbidden_dir(
            Path::new("/var/root"),
            Path::new("/Users/alice/Library/Application Support/Demo")
        ));

        let lower_lib = dir.path().join("library/App/target");
        fs::create_dir_all(&lower_lib).unwrap();
        assert!(validate_artifact(&lower_lib, dir.path()).is_err());
        let upper_git = dir.path().join("repo/.GIT/target");
        fs::create_dir_all(&upper_git).unwrap();
        assert!(validate_artifact(&upper_git, dir.path()).is_err());
        assert!(is_forbidden_dir(dir.path(), &dir.path().join("library/App")));
        // System `/Library` must be rejected even when home is a different directory.
        assert!(validate_artifact(
            Path::new("/Library/Application Support/Demo/target"),
            dir.path()
        )
        .is_err());
    }
}
