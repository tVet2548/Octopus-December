use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VfsError {
    EmptyRoot,
    NotInitialized,
    InvalidPath,
    EscapeAttempt(String),
    IoFailure(String),
}

impl std::fmt::Display for VfsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VfsError::EmptyRoot => write!(f, "Sandbox root path is empty"),
            VfsError::NotInitialized => write!(f, "Sandbox VFS is not initialized"),
            VfsError::InvalidPath => write!(f, "Guest path is invalid or contains null bytes"),
            VfsError::EscapeAttempt(p) => write!(f, "Blocked sandbox escape attempt: {}", p),
            VfsError::IoFailure(msg) => write!(f, "Filesystem error: {}", msg),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SandboxVfs {
    sandbox_root: PathBuf,
    rootfs_root: PathBuf,
}

impl SandboxVfs {
    pub fn init(root: &Path) -> Result<Self, VfsError> {
        if root.as_os_str().is_empty() {
            return Err(VfsError::EmptyRoot);
        }

        fs::create_dir_all(root).map_err(|e| VfsError::IoFailure(e.to_string()))?;
        let canonical_root =
            fs::canonicalize(root).map_err(|e| VfsError::IoFailure(e.to_string()))?;

        let required_dirs = [
            "rootfs",
            "rootfs/Applications",
            "rootfs/Library",
            "rootfs/System/Library/LaunchDaemons",
            "rootfs/private/var/mobile",
            "rootfs/usr/lib",
            "firmware",
            "shader_cache",
            "snapshots",
            "logs",
        ];

        for rel in &required_dirs {
            let target = canonical_root.join(rel);
            fs::create_dir_all(&target).map_err(|e| VfsError::IoFailure(e.to_string()))?;
        }

        let rootfs_root = canonical_root.join("rootfs");
        Ok(Self {
            sandbox_root: canonical_root,
            rootfs_root,
        })
    }

    pub fn sandbox_root(&self) -> &Path {
        &self.sandbox_root
    }

    pub fn rootfs_root(&self) -> &Path {
        &self.rootfs_root
    }

    /// Lexically resolves a guest iOS path (e.g. `/var/mobile/Library`) strictly inside
    /// `<sandbox_root>/rootfs`. Rejects any traversal (`..`) that attempts to climb above `/`,
    /// and verifies symlink safety for existing path prefixes.
    pub fn resolve_guest_path(&self, guest_path: &str) -> Result<PathBuf, VfsError> {
        if guest_path.is_empty() || guest_path.contains('\0') {
            return Err(VfsError::InvalidPath);
        }

        // Normalize guest path components in virtual iOS root namespace.
        let mut stack: Vec<String> = Vec::new();
        let normalized_input = guest_path.replace('\\', "/");

        for comp in Path::new(&normalized_input).components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    if stack.pop().is_none() {
                        return Err(VfsError::EscapeAttempt(guest_path.to_string()));
                    }
                }
                Component::Normal(seg) => {
                    let s = seg.to_str().ok_or(VfsError::InvalidPath)?;
                    if s == ".." {
                        if stack.pop().is_none() {
                            return Err(VfsError::EscapeAttempt(guest_path.to_string()));
                        }
                    } else if s != "." && !s.is_empty() {
                        stack.push(s.to_string());
                    }
                }
                Component::Prefix(_) => return Err(VfsError::InvalidPath),
            }
        }

        // Redirect iOS `/var` -> `/private/var`, `/tmp` -> `/private/tmp`, `/etc` -> `/private/etc`
        // matching Darwin XNU symlink semantics without creating host-escape symlinks.
        if let Some(first) = stack.first() {
            if first == "var" || first == "tmp" || first == "etc" {
                stack.insert(0, "private".to_string());
            }
        }

        let mut resolved = self.rootfs_root.clone();
        for seg in &stack {
            resolved.push(seg);
        }

        // Verify the deepest existing ancestor does not escape rootfs via host symlink.
        let mut probe = resolved.clone();
        while !probe.exists() {
            if !probe.pop() {
                break;
            }
        }
        if probe.exists() {
            let canonical_probe =
                fs::canonicalize(&probe).map_err(|e| VfsError::IoFailure(e.to_string()))?;
            if !canonical_probe.starts_with(&self.sandbox_root) {
                return Err(VfsError::EscapeAttempt(guest_path.to_string()));
            }
        }

        Ok(resolved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_sandbox(name: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!("iosvm_test_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn redirects_ios_paths_inside_rootfs() {
        let root = temp_sandbox("redirect");
        let vfs = SandboxVfs::init(&root).expect("init vfs");

        let resolved = vfs
            .resolve_guest_path("/var/mobile/Library/Preferences")
            .expect("resolve /var");
        assert!(resolved.starts_with(vfs.rootfs_root()));
        assert!(resolved.ends_with("private/var/mobile/Library/Preferences"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn blocks_parent_traversal_escape() {
        let root = temp_sandbox("escape");
        let vfs = SandboxVfs::init(&root).expect("init vfs");

        let err = vfs
            .resolve_guest_path("/System/../../etc/passwd")
            .expect_err("must reject escape above root");
        assert!(matches!(err, VfsError::EscapeAttempt(_)));

        let _ = fs::remove_dir_all(&root);
    }
}
