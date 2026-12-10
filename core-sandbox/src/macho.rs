pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;
pub const MH_EXECUTE: u32 = 0x2;
pub const LC_UNIXTHREAD: u32 = 0x5;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_MAIN: u32 = 0x8000_0028;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachOInfo {
    pub cpu_type: u32,
    pub file_type: u32,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub has_text_segment: bool,
    pub has_lc_main: bool,
    pub has_unix_thread: bool,
    pub total_size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachOError {
    TooSmall,
    InvalidMagic(u32),
    UnsupportedCpu(u32),
    MalformedCommands,
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub fn validate_macho_arm64(bytes: &[u8]) -> Result<MachOInfo, MachOError> {
    const HEADER_SIZE: usize = 32;
    if bytes.len() < HEADER_SIZE {
        return Err(MachOError::TooSmall);
    }

    let magic = read_u32_le(bytes, 0).ok_or(MachOError::TooSmall)?;
    if magic != MH_MAGIC_64 {
        return Err(MachOError::InvalidMagic(magic));
    }

    let cpu_type = read_u32_le(bytes, 4).ok_or(MachOError::TooSmall)?;
    if cpu_type != CPU_TYPE_ARM64 {
        return Err(MachOError::UnsupportedCpu(cpu_type));
    }

    let file_type = read_u32_le(bytes, 12).ok_or(MachOError::TooSmall)?;
    let ncmds = read_u32_le(bytes, 16).ok_or(MachOError::TooSmall)?;
    let sizeofcmds = read_u32_le(bytes, 20).ok_or(MachOError::TooSmall)?;

    let cmds_end = HEADER_SIZE
        .checked_add(sizeofcmds as usize)
        .ok_or(MachOError::MalformedCommands)?;
    if cmds_end > bytes.len() {
        return Err(MachOError::MalformedCommands);
    }

    let mut offset = HEADER_SIZE;
    let mut has_text_segment = false;
    let mut has_lc_main = false;
    let mut has_unix_thread = false;

    for _ in 0..ncmds {
        if offset + 8 > cmds_end {
            return Err(MachOError::MalformedCommands);
        }
        let cmd = read_u32_le(bytes, offset).ok_or(MachOError::MalformedCommands)?;
        let cmdsize = read_u32_le(bytes, offset + 4).ok_or(MachOError::MalformedCommands)?;
        if cmdsize < 8 || offset + (cmdsize as usize) > cmds_end {
            return Err(MachOError::MalformedCommands);
        }

        if cmd == LC_SEGMENT_64 && cmdsize >= 24 {
            if let Some(segname) = bytes.get(offset + 8..offset + 24) {
                if segname.starts_with(b"__TEXT\0") || segname.starts_with(b"__TEXT_EXEC\0") {
                    has_text_segment = true;
                }
            }
        } else if cmd == LC_MAIN && cmdsize >= 24 {
            has_lc_main = true;
        } else if cmd == LC_UNIXTHREAD && cmdsize >= 16 + 33 * 8 {
            has_unix_thread = true;
        }

        offset += cmdsize as usize;
    }

    Ok(MachOInfo {
        cpu_type,
        file_type,
        ncmds,
        sizeofcmds,
        has_text_segment,
        has_lc_main,
        has_unix_thread,
        total_size: bytes.len(),
    })
}

/// Builds a minimal valid 64-bit ARM64 Mach-O header + `__TEXT` + `LC_MAIN` buffer for
/// Phase 1 self-testing and Dummy Stub verification.
pub fn build_minimal_arm64_stub() -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    // mach_header_64 (32 bytes)
    buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    buf[8..12].copy_from_slice(&0u32.to_le_bytes()); // CPU_SUBTYPE_ARM64_ALL
    buf[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
    buf[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds = 2
    buf[20..24].copy_from_slice(&96u32.to_le_bytes()); // sizeofcmds = 72 + 24
    buf[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes()); // MH_NOUNDEFS | MH_PIE

    // Command 1: LC_SEGMENT_64 (__TEXT, cmdsize = 72)
    buf[32..36].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    buf[36..40].copy_from_slice(&72u32.to_le_bytes());
    buf[40..47].copy_from_slice(b"__TEXT\0");
    buf[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
    buf[64..72].copy_from_slice(&4096u64.to_le_bytes()); // vmsize
    buf[80..88].copy_from_slice(&4096u64.to_le_bytes()); // filesize

    // Command 2: LC_MAIN (cmdsize = 24)
    buf[104..108].copy_from_slice(&LC_MAIN.to_le_bytes());
    buf[108..112].copy_from_slice(&24u32.to_le_bytes());
    buf[112..120].copy_from_slice(&128u64.to_le_bytes()); // entryoff

    // ARM64 ret instruction (0xD65F03C0) at entryoff 128
    buf[128..132].copy_from_slice(&0xD65F_03C0u32.to_le_bytes());
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_minimal_arm64_macho_stub() {
        let stub = build_minimal_arm64_stub();
        let info = validate_macho_arm64(&stub).expect("stub must parse cleanly");
        assert_eq!(info.cpu_type, CPU_TYPE_ARM64);
        assert_eq!(info.file_type, MH_EXECUTE);
        assert!(info.has_text_segment);
        assert!(info.has_lc_main);
    }

    #[test]
    fn rejects_corrupt_magic() {
        let mut bad = build_minimal_arm64_stub();
        bad[0] = 0x00;
        assert!(matches!(
            validate_macho_arm64(&bad),
            Err(MachOError::InvalidMagic(_))
        ));
    }
}
