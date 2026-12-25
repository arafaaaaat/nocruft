use crate::core::ScanCategory;
use crate::core::ScanNode;
use crate::fs_guard::measure_path;
use crate::scanners::{CatalogTarget, ScanContext, scan_home_catalog, wrap_group};
use std::fs;

/// Exact developer cache catalog from `DeveloperJunkScanning.framework`.
const DEV_JUNK_TARGETS: &[CatalogTarget] = &[
    CatalogTarget {
        app_name: "Homebrew",
        rel_path: "Library/Caches/Homebrew",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Cargo",
        rel_path: ".cargo/registry/cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Rustup",
        rel_path: ".rustup/downloads",
        recommended: true,
    },
    CatalogTarget {
        app_name: "pip",
        rel_path: "Library/Caches/pip",
        recommended: true,
    },
    CatalogTarget {
        app_name: "pnpm",
        rel_path: "Library/pnpm/store",
        recommended: false,
    },
    CatalogTarget {
        app_name: "Yarn",
        rel_path: "Library/Caches/Yarn",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Bun",
        rel_path: ".bun/install/cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Deno",
        rel_path: "Library/Caches/deno",
        recommended: true,
    },
    CatalogTarget {
        app_name: "mise",
        rel_path: "Library/Caches/mise",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Go Build",
        rel_path: "Library/Caches/go-build",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Gradle",
        rel_path: ".gradle/caches/build-cache-1",
        recommended: true,
    },
    CatalogTarget {
        app_name: "CocoaPods",
        rel_path: "Library/Caches/CocoaPods",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Docker Buildx",
        rel_path: ".docker/buildx/cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "JetBrains Logs",
        rel_path: "Library/Logs/JetBrains",
        recommended: true,
    },
    CatalogTarget {
        app_name: "VS Code Cache",
        rel_path: "Library/Caches/com.microsoft.VSCode/Cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "VS Code CachedData",
        rel_path: "Library/Application Support/Code/CachedData",
        recommended: true,
    },
    CatalogTarget {
        app_name: "VS Code VSIXs",
        rel_path: "Library/Application Support/Code/CachedExtensionVSIXs",
        recommended: true,
    },
    CatalogTarget {
        app_name: "VS Code GPUCache",
        rel_path: "Library/Application Support/Code/GPUCache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "VS Code DawnGraphite",
        rel_path: "Library/Application Support/Code/DawnGraphiteCache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "VS Code DawnWebGPU",
        rel_path: "Library/Application Support/Code/DawnWebGPUCache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "VS Code WebStorage",
        rel_path: "Library/Application Support/Code/WebStorage",
        recommended: false,
    },
    CatalogTarget {
        app_name: "VS Code ServiceWorker",
        rel_path: "Library/Application Support/Code/Service Worker/CacheStorage",
        recommended: true,
    },
];

/// Exact AI tool cache catalog from `AIToolScanning.framework`.
const AI_JUNK_TARGETS: &[CatalogTarget] = &[
    CatalogTarget {
        app_name: "Claude Code",
        rel_path: ".claude/cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Claude Code",
        rel_path: ".claude/debug",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Claude Code",
        rel_path: ".claude/telemetry",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Claude Code",
        rel_path: ".claude/stats-cache.json",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Claude Code",
        rel_path: ".claude/mcp-needs-auth-cache.json",
        recommended: false,
    },
    CatalogTarget {
        app_name: "Claude Code",
        rel_path: ".claude/plugins/install-counts-cache.json",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Claude Desktop",
        rel_path: "Library/Application Support/Claude/Cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Claude Desktop",
        rel_path: "Library/Application Support/Claude/Code Cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Claude Desktop",
        rel_path: "Library/Application Support/Claude/GPUCache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Codex",
        rel_path: ".codex/cache/codex_apps_tools",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Codex",
        rel_path: ".codex/cache/codex_apps_server_info",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Codex",
        rel_path: ".codex/tmp",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Gemini / Antigravity",
        rel_path: ".gemini/tmp",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Gemini / Antigravity",
        rel_path: ".gemini/antigravity-browser-profile/Default/Cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Gemini / Antigravity",
        rel_path: ".gemini/antigravity-browser-profile/Default/Code Cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Gemini / Antigravity",
        rel_path: ".gemini/antigravity-browser-profile/Default/GPUCache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Gemini / Antigravity",
        rel_path: ".gemini/antigravity-browser-profile/Default/DawnGraphiteCache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Gemini / Antigravity",
        rel_path: ".gemini/antigravity-browser-profile/Default/DawnWebGPUCache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Gemini / Antigravity",
        rel_path: ".gemini/antigravity-browser-profile/Default/Service Worker/CacheStorage",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Gemini / Antigravity",
        rel_path: ".gemini/antigravity-browser-profile/GraphiteDawnCache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Gemini / Antigravity",
        rel_path: ".gemini/antigravity-browser-profile/component_crx_cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Gemini / Antigravity",
        rel_path: ".gemini/antigravity-browser-profile/extensions_crx_cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Cursor",
        rel_path: "Library/Application Support/Cursor/Cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Cursor",
        rel_path: "Library/Application Support/Cursor/Code Cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Cursor",
        rel_path: "Library/Application Support/Cursor/GPUCache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "OpenCode",
        rel_path: ".cache/opencode",
        recommended: true,
    },
    CatalogTarget {
        app_name: "OpenCode",
        rel_path: ".local/share/opencode/log",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Chrome DevTools MCP",
        rel_path: ".cache/chrome-devtools-mcp/chrome-profile/Default/Cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Chrome DevTools MCP",
        rel_path: ".cache/chrome-devtools-mcp/chrome-profile/Default/Code Cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Chrome DevTools MCP",
        rel_path: ".cache/chrome-devtools-mcp/chrome-profile/Default/GPUCache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Chrome DevTools MCP",
        rel_path: ".cache/chrome-devtools-mcp/chrome-profile/Default/DawnCache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Chrome DevTools MCP",
        rel_path: ".cache/chrome-devtools-mcp/chrome-profile/Default/GrShaderCache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Chrome DevTools MCP",
        rel_path: ".cache/chrome-devtools-mcp/chrome-profile/Default/GraphiteDawnCache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Chrome DevTools MCP",
        rel_path: ".cache/chrome-devtools-mcp/chrome-profile/Default/Service Worker/CacheStorage",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Chrome DevTools MCP",
        rel_path: ".cache/chrome-devtools-mcp/chrome-profile/GraphiteDawnCache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Chrome DevTools MCP",
        rel_path: ".cache/chrome-devtools-mcp/chrome-profile/component_crx_cache",
        recommended: true,
    },
    CatalogTarget {
        app_name: "Chrome DevTools MCP",
        rel_path: ".cache/chrome-devtools-mcp/chrome-profile/extensions_crx_cache",
        recommended: true,
    },
];

pub fn scan_developer_junk(ctx: &ScanContext) -> Option<ScanNode> {
    scan_home_catalog(
        ctx,
        ScanCategory::DeveloperJunk,
        "developer_junk",
        "Developer Junk",
        DEV_JUNK_TARGETS,
    )
}

pub fn scan_ai_junk(ctx: &ScanContext) -> Option<ScanNode> {
    scan_home_catalog(
        ctx,
        ScanCategory::AiClutter,
        "ai_junk_files",
        "AI Tool Junk",
        AI_JUNK_TARGETS,
    )
}

/// Scans local LLM model weights (`LocalModelScanning.framework`: Ollama, LM Studio, HuggingFace).
/// Always defaults to unselected (`recommended: false`) so users explicitly choose which weights to delete.
pub fn scan_local_models(ctx: &ScanContext) -> Option<ScanNode> {
    let mut items = Vec::new();
    let stores = [
        ("Ollama Models", ctx.home.join(".ollama/models")),
        ("LM Studio Models", ctx.home.join(".lmstudio/models")),
        ("LM Studio Cache", ctx.home.join(".cache/lm-studio/models")),
        ("HuggingFace Hub", ctx.home.join(".cache/huggingface/hub")),
    ];

    for (store_name, base) in stores {
        // Keep Ollama as one atomic store entry rather than splitting shared `blobs/` and `manifests/`.
        if store_name == "Ollama Models" {
            if base.is_dir() && !ctx.is_skipped(&base, "local_models") {
                let sz = measure_path(&base, &ctx.cancel).physical_bytes;
                if sz > 0 {
                    let mut n = ScanNode::leaf(
                        ScanCategory::LocalModels,
                        "local_models",
                        "Ollama Models (all)".to_string(),
                        base,
                        sz,
                        false,
                    );
                    n.app_name = Some(store_name.to_string());
                    items.push(n);
                }
            }
            continue;
        }
        let Ok(rd) = fs::read_dir(&base) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if ctx.is_skipped(&p, "local_models") {
                continue;
            }
            let sz = measure_path(&p, &ctx.cancel).physical_bytes;
            if sz > 0 {
                let title = format!("{store_name}: {}", ent.file_name().to_string_lossy());
                let mut n = ScanNode::leaf(
                    ScanCategory::LocalModels,
                    "local_models",
                    title,
                    p,
                    sz,
                    false,
                );
                n.app_name = Some(store_name.to_string());
                items.push(n);
            }
        }
    }

    wrap_group(
        ScanCategory::LocalModels,
        "local_models",
        "Local AI Models",
        items,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::SelectionState;
    use crate::kb::IgnoreMatcher;
    use tempfile::tempdir;

    #[test]
    fn finds_dev_ai_and_unselected_local_models() {
        let dir = tempdir().unwrap();
        let cargo_cache = dir.path().join(".cargo/registry/cache");
        fs::create_dir_all(&cargo_cache).unwrap();
        fs::write(cargo_cache.join("crate.crate"), vec![1u8; 4096]).unwrap();

        let claude_dbg = dir.path().join(".claude/debug");
        fs::create_dir_all(&claude_dbg).unwrap();
        fs::write(claude_dbg.join("run.log"), vec![2u8; 2048]).unwrap();

        let ollama = dir.path().join(".ollama/models/blobs");
        fs::create_dir_all(&ollama).unwrap();
        fs::write(ollama.join("sha256-abc"), vec![3u8; 8192]).unwrap();

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let dev = scan_developer_junk(&ctx).unwrap();
        let ai = scan_ai_junk(&ctx).unwrap();
        let lm = scan_local_models(&ctx).unwrap();

        assert!(dev.size_bytes > 0);
        assert_eq!(ai.selected, SelectionState::Selected);
        // Local models must never be auto-selected.
        assert_eq!(lm.selected, SelectionState::Deselected);
    }
}
