use byteorder::{ByteOrder, LittleEndian};
use thiserror::Error;

pub const VENDOR_BOOT_MAGIC: [u8; 8] = *b"VNDRBOOT";
pub const VENDOR_BOOT_PAGE_SIZE: usize = 4096;
pub const VENDOR_BOOT_NAME_SIZE: usize = 16;
pub const VENDOR_BOOT_CMDLINE_SIZE: usize = 2048;
pub const VENDOR_RAMDISK_NAME_SIZE: usize = 32;
pub const VENDOR_RAMDISK_BOARD_ID_SIZE: usize = 16;
pub const VENDOR_RAMDISK_TABLE_ENTRY_SIZE: usize = 4 + 4 + 4 + VENDOR_RAMDISK_NAME_SIZE + 4 * VENDOR_RAMDISK_BOARD_ID_SIZE;
pub const VENDOR_BOOT_HEADER_V3_SIZE: usize = 2112;
pub const VENDOR_BOOT_HEADER_V4_SIZE: usize = 2128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VendorBootVersion {
    V3,
    V4,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VendorBootError {
    #[error("vendor_boot is too short: expected at least {expected} bytes, got {got}")]
    BufferTooShort { expected: usize, got: usize },
    #[error("invalid vendor_boot magic")]
    InvalidMagic,
    #[error("unsupported vendor_boot header version {0}")]
    UnsupportedVersion(u32),
    #[error("invalid vendor_boot page size {0}")]
    InvalidPageSize(u32),
    #[error("invalid vendor_boot header_size {actual}, expected {expected}")]
    InvalidHeaderSize { actual: u32, expected: u32 },
    #[error("unsupported vendor ramdisk table entry size {0}")]
    UnsupportedTableEntrySize(u32),
    #[error("vendor ramdisk table size {size} does not equal {entries} entries")]
    InvalidTableSize { size: u32, entries: u64 },
    #[error("vendor_boot section {section} exceeds image: offset {offset}, size {size}, image {image}")]
    SectionBounds { section: &'static str, offset: usize, size: usize, image: usize },
    #[error("vendor ramdisk entry {index} exceeds ramdisk: offset {offset}, size {size}, ramdisk {ramdisk}")]
    RamdiskEntryOutOfBounds { index: usize, offset: u32, size: u32, ramdisk: u32 },
    #[error("duplicate vendor ramdisk name {name:?}")]
    DuplicateRamdiskName { name: String },
    #[error("vendor ramdisk name is not valid UTF-8 at entry {index}")]
    InvalidRamdiskName { index: usize },
    #[error("a named vendor ramdisk requires vendor_boot v4")]
    NamedRamdiskNeedsV4,
    #[error("vendor ramdisk {0:?} was not found")]
    RamdiskNotFound(String),
    #[error("noncontiguous vendor ramdisk table at entry {index}: offset {actual}, expected {expected}")]
    NoncontiguousRamdisk { index: usize, actual: u32, expected: u32 },
    #[error("vendor ramdisk table covers {actual} bytes, header declares {expected}")]
    IncompleteRamdiskTable { actual: u32, expected: u32 },
    #[error("replacement {0} must not be empty")]
    EmptyReplacement(&'static str),
    #[error("sparse replacement {0} is not supported")]
    SparseReplacement(&'static str),
    #[error("vendor_boot layout does not fit: needs {needed} bytes before the footer, capacity {capacity}")]
    RepackDoesNotFit { needed: usize, capacity: usize },
    #[error("cannot reserve {0} bytes for the repacked vendor_boot image")]
    AllocationFailed(usize),
    #[error("arithmetic overflow while calculating vendor_boot layout")]
    ArithmeticOverflow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorBootHeader {
    pub version: VendorBootVersion,
    pub page_size: u32,
    pub kernel_addr: u32,
    pub ramdisk_addr: u32,
    pub vendor_ramdisk_size: u32,
    pub cmdline: String,
    pub tags_addr: u32,
    pub name: String,
    pub header_size: u32,
    pub dtb_size: u32,
    pub dtb_addr: u64,
    pub vendor_ramdisk_table_size: u32,
    pub vendor_ramdisk_table_entry_num: u32,
    pub vendor_ramdisk_table_entry_size: u32,
    pub bootconfig_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorRamdiskTableEntry {
    pub ramdisk_size: u32,
    pub ramdisk_offset: u32,
    pub ramdisk_type: u32,
    pub ramdisk_name: String,
    pub board_id: [u32; VENDOR_RAMDISK_BOARD_ID_SIZE],
}

impl VendorRamdiskTableEntry {
    pub fn new(name: &[u8], ramdisk_size: u32, ramdisk_type: u32) -> Self {
        Self {
            ramdisk_size,
            ramdisk_offset: 0,
            ramdisk_type,
            ramdisk_name: String::from_utf8_lossy(name).into_owned(),
            board_id: [0; VENDOR_RAMDISK_BOARD_ID_SIZE],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VendorBootSectionOffsets {
    pub header: usize,
    pub ramdisk: usize,
    pub dtb: usize,
    pub table: usize,
    pub bootconfig: usize,
    pub end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorBootImage<'a> {
    pub header: VendorBootHeader,
    pub data: &'a [u8],
    entries: Vec<VendorRamdiskTableEntry>,
    offsets: VendorBootSectionOffsets,
}

impl<'a> VendorBootImage<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, VendorBootError> {
        if data.len() < VENDOR_BOOT_HEADER_V3_SIZE {
            return Err(VendorBootError::BufferTooShort { expected: VENDOR_BOOT_HEADER_V3_SIZE, got: data.len() });
        }
        if data[..8] != VENDOR_BOOT_MAGIC {
            return Err(VendorBootError::InvalidMagic);
        }
        let raw_version = u32_at(data, 8);
        let version = match raw_version {
            3 => VendorBootVersion::V3,
            4 => VendorBootVersion::V4,
            other => return Err(VendorBootError::UnsupportedVersion(other)),
        };
        let header_len = match version { VendorBootVersion::V3 => VENDOR_BOOT_HEADER_V3_SIZE, VendorBootVersion::V4 => VENDOR_BOOT_HEADER_V4_SIZE };
        if data.len() < header_len { return Err(VendorBootError::BufferTooShort { expected: header_len, got: data.len() }); }
        let page_size = u32_at(data, 12);
        if page_size == 0 { return Err(VendorBootError::InvalidPageSize(page_size)); }
        let header_size = u32_at(data, 2096);
        if header_size != header_len as u32 { return Err(VendorBootError::InvalidHeaderSize { actual: header_size, expected: header_len as u32 }); }
        let header = VendorBootHeader {
            version, page_size, kernel_addr: u32_at(data, 16), ramdisk_addr: u32_at(data, 20),
            vendor_ramdisk_size: u32_at(data, 24), cmdline: fixed_string(&data[28..2076]),
            tags_addr: u32_at(data, 2076), name: fixed_string(&data[2080..2096]), header_size,
            dtb_size: u32_at(data, 2100), dtb_addr: u64_at(data, 2104),
            vendor_ramdisk_table_size: if version == VendorBootVersion::V4 { u32_at(data, 2112) } else { 0 },
            vendor_ramdisk_table_entry_num: if version == VendorBootVersion::V4 { u32_at(data, 2116) } else { 0 },
            vendor_ramdisk_table_entry_size: if version == VendorBootVersion::V4 { u32_at(data, 2120) } else { 0 },
            bootconfig_size: if version == VendorBootVersion::V4 { u32_at(data, 2124) } else { 0 },
        };
        let offsets = section_offsets_for(&header)?;
        ensure_section(data, "header", 0, offsets.ramdisk)?;
        ensure_section(data, "vendor ramdisk", offsets.ramdisk, offsets.dtb - offsets.ramdisk)?;
        ensure_section(data, "dtb", offsets.dtb, offsets.table - offsets.dtb)?;
        if version == VendorBootVersion::V4 {
            ensure_section(data, "vendor ramdisk table", offsets.table, offsets.bootconfig - offsets.table)?;
            ensure_section(data, "bootconfig", offsets.bootconfig, offsets.end - offsets.bootconfig)?;
            if header.vendor_ramdisk_table_entry_size != VENDOR_RAMDISK_TABLE_ENTRY_SIZE as u32 {
                return Err(VendorBootError::UnsupportedTableEntrySize(header.vendor_ramdisk_table_entry_size));
            }
            let expected = (header.vendor_ramdisk_table_entry_num as u64)
                .checked_mul(header.vendor_ramdisk_table_entry_size as u64).ok_or(VendorBootError::ArithmeticOverflow)?;
            if expected != header.vendor_ramdisk_table_size as u64 {
                return Err(VendorBootError::InvalidTableSize { size: header.vendor_ramdisk_table_size, entries: expected });
            }
        }
        let mut entries = Vec::new();
        let table_bytes = if version == VendorBootVersion::V4 { header.vendor_ramdisk_table_entry_num as usize } else { 0 };
        for index in 0..table_bytes {
            let start = offsets.table + index * VENDOR_RAMDISK_TABLE_ENTRY_SIZE;
            let entry = parse_entry(&data[start..start + VENDOR_RAMDISK_TABLE_ENTRY_SIZE], index)?;
            let end = entry.ramdisk_offset.checked_add(entry.ramdisk_size).ok_or(VendorBootError::ArithmeticOverflow)?;
            if end > header.vendor_ramdisk_size {
                return Err(VendorBootError::RamdiskEntryOutOfBounds { index, offset: entry.ramdisk_offset, size: entry.ramdisk_size, ramdisk: header.vendor_ramdisk_size });
            }
            if entries.iter().any(|old: &VendorRamdiskTableEntry| old.ramdisk_name == entry.ramdisk_name) {
                return Err(VendorBootError::DuplicateRamdiskName { name: entry.ramdisk_name });
            }
            entries.push(entry);
        }
        Ok(Self { header, data, entries, offsets })
    }

    pub fn entries(&self) -> &[VendorRamdiskTableEntry] { &self.entries }
    pub fn section_offsets(&self) -> Result<VendorBootSectionOffsets, VendorBootError> { Ok(self.offsets) }
    pub fn ramdisk(&self) -> &'a [u8] { &self.data[self.offsets.ramdisk..self.offsets.ramdisk + self.header.vendor_ramdisk_size as usize] }
    pub fn dtb(&self) -> &'a [u8] { &self.data[self.offsets.dtb..self.offsets.dtb + self.header.dtb_size as usize] }
    pub fn bootconfig(&self) -> &'a [u8] { &self.data[self.offsets.bootconfig..self.offsets.bootconfig + self.header.bootconfig_size as usize] }
}

/// Repack a complete v3/v4 partition image, keeping its original length.
/// `default` replaces the whole ramdisk; v4 then has one unnamed entry.
/// For a named v4 fragment, only that fragment and the corresponding table
/// extents change. DTB and bootconfig are opaque, not parsed or regenerated.
/// This preserves an existing AVB footer as metadata; it does not sign the image.
pub fn repack_vendor_ramdisk(
    image: &[u8],
    name: &str,
    replacement: &[u8],
    replacement_dtb: Option<&[u8]>,
) -> Result<Vec<u8>, VendorBootError> {
    use VendorBootError::*;
    let length = |n: usize| u32::try_from(n).map_err(|_| ArithmeticOverflow);
    for (label, bytes) in [("ramdisk", Some(replacement)), ("DTB", replacement_dtb)] {
        if let Some(bytes) = bytes {
            if bytes.is_empty() {
                return Err(EmptyReplacement(label));
            }
            if bytes.starts_with(&crate::sparse::SPARSE_HEADER_MAGIC.to_le_bytes()) {
                return Err(SparseReplacement(label));
            }
        }
    }
    let old = VendorBootImage::parse(image)?;
    let fragment = if name == "default" {
        None
    } else {
        if old.header.version != VendorBootVersion::V4 {
            return Err(NamedRamdiskNeedsV4);
        }
        // AOSP repacks the table in order. Refuse inconsistent offsets
        // rather than treating one entry's bytes as another fragment.
        let mut offset = 0u32;
        for (index, entry) in old.entries.iter().enumerate() {
            if entry.ramdisk_offset != offset {
                return Err(NoncontiguousRamdisk { index, actual: entry.ramdisk_offset, expected: offset });
            }
            offset = offset.checked_add(entry.ramdisk_size).ok_or(ArithmeticOverflow)?;
        }
        if offset != old.header.vendor_ramdisk_size {
            return Err(IncompleteRamdiskTable { actual: offset, expected: old.header.vendor_ramdisk_size });
        }
        Some(old.entries.iter().position(|entry| entry.ramdisk_name == name)
            .ok_or_else(|| RamdiskNotFound(name.to_owned()))?)
    };
    let replacement_len = length(replacement.len())?;
    let mut header = old.header.clone();
    header.vendor_ramdisk_size = if let Some(index) = fragment {
        (header.vendor_ramdisk_size - old.entries[index].ramdisk_size)
            .checked_add(replacement_len).ok_or(ArithmeticOverflow)?
    } else {
        if header.version == VendorBootVersion::V4 {
            header.vendor_ramdisk_table_size = VENDOR_RAMDISK_TABLE_ENTRY_SIZE as u32;
            header.vendor_ramdisk_table_entry_num = 1;
        }
        replacement_len
    };
    if let Some(dtb) = replacement_dtb {
        header.dtb_size = length(dtb.len())?;
    }
    let new = section_offsets_for(&header)?;
    let footer = image.len().checked_sub(64).filter(|&at| image[at..].starts_with(b"AVBf"));
    let capacity = footer.unwrap_or(image.len());
    let needed = old.offsets.end.max(new.end);
    if needed > capacity {
        return Err(RepackDoesNotFit { needed, capacity });
    }

    let mut output = Vec::new();
    output.try_reserve_exact(image.len()).map_err(|_| AllocationFailed(image.len()))?;
    output.resize(image.len(), 0);
    output[..new.ramdisk].copy_from_slice(&image[..old.offsets.ramdisk]);
    LittleEndian::write_u32(&mut output[24..28], header.vendor_ramdisk_size);
    LittleEndian::write_u32(&mut output[2100..2104], header.dtb_size);

    let ramdisk = &mut output[new.ramdisk..new.ramdisk + header.vendor_ramdisk_size as usize];
    if let Some(index) = fragment {
        let entry = &old.entries[index];
        let start = entry.ramdisk_offset as usize;
        let end = start + entry.ramdisk_size as usize;
        let (prefix, rest) = ramdisk.split_at_mut(start);
        let (middle, suffix) = rest.split_at_mut(replacement.len());
        prefix.copy_from_slice(&old.ramdisk()[..start]);
        middle.copy_from_slice(replacement);
        suffix.copy_from_slice(&old.ramdisk()[end..]);
    } else {
        ramdisk.copy_from_slice(replacement);
    }

    if let Some(dtb) = replacement_dtb {
        output[new.dtb..new.dtb + dtb.len()].copy_from_slice(dtb);
    } else {
        output[new.dtb..new.table].copy_from_slice(&image[old.offsets.dtb..old.offsets.table]);
    }
    if header.version == VendorBootVersion::V4 {
        LittleEndian::write_u32(&mut output[2112..2116], header.vendor_ramdisk_table_size);
        LittleEndian::write_u32(&mut output[2116..2120], header.vendor_ramdisk_table_entry_num);
        if let Some(index) = fragment {
            output[new.table..new.bootconfig].copy_from_slice(&image[old.offsets.table..old.offsets.bootconfig]);
            let mut offset = 0u32;
            for (i, old_entry) in old.entries.iter().enumerate() {
                let start = new.table + i * VENDOR_RAMDISK_TABLE_ENTRY_SIZE;
                let size = if i == index { replacement_len } else { old_entry.ramdisk_size };
                LittleEndian::write_u32(&mut output[start..start + 4], size);
                LittleEndian::write_u32(&mut output[start + 4..start + 8], offset);
                offset += size; // Total is checked above.
            }
        } else {
            LittleEndian::write_u32(&mut output[new.table..new.table + 4], replacement_len);
        }
        output[new.bootconfig..new.end].copy_from_slice(&image[old.offsets.bootconfig..old.offsets.end]);
    }
    if let Some(at) = footer {
        output[at..].copy_from_slice(&image[at..]);
    }
    Ok(output)
}

fn section_offsets_for(h: &VendorBootHeader) -> Result<VendorBootSectionOffsets, VendorBootError> {
    let page = h.page_size as usize;
    let align = |n: usize| n.checked_add(page - 1).map(|v| v / page * page).ok_or(VendorBootError::ArithmeticOverflow);
    let header = align(h.header_size as usize)?;
    let ramdisk = header;
    let dtb = ramdisk.checked_add(align(h.vendor_ramdisk_size as usize)?).ok_or(VendorBootError::ArithmeticOverflow)?;
    let table = dtb.checked_add(align(h.dtb_size as usize)?).ok_or(VendorBootError::ArithmeticOverflow)?;
    let bootconfig = table.checked_add(align(h.vendor_ramdisk_table_size as usize)?).ok_or(VendorBootError::ArithmeticOverflow)?;
    let end = bootconfig.checked_add(align(h.bootconfig_size as usize)?).ok_or(VendorBootError::ArithmeticOverflow)?;
    Ok(VendorBootSectionOffsets { header, ramdisk, dtb, table, bootconfig, end })
}

fn ensure_section(data: &[u8], section: &'static str, offset: usize, size: usize) -> Result<(), VendorBootError> {
    let end = offset.checked_add(size).ok_or(VendorBootError::ArithmeticOverflow)?;
    if end > data.len() { return Err(VendorBootError::SectionBounds { section, offset, size, image: data.len() }); }
    Ok(())
}

fn parse_entry(data: &[u8], index: usize) -> Result<VendorRamdiskTableEntry, VendorBootError> {
    let mut name_bytes = &data[12..44];
    if let Some(end) = name_bytes.iter().position(|&b| b == 0) { name_bytes = &name_bytes[..end]; }
    let name = std::str::from_utf8(name_bytes).map_err(|_| VendorBootError::InvalidRamdiskName { index })?.to_owned();
    let mut board_id = [0u32; VENDOR_RAMDISK_BOARD_ID_SIZE];
    for (i, word) in board_id.iter_mut().enumerate() { *word = u32_at(data, 44 + i * 4); }
    Ok(VendorRamdiskTableEntry { ramdisk_size: u32_at(data, 0), ramdisk_offset: u32_at(data, 4), ramdisk_type: u32_at(data, 8), ramdisk_name: name, board_id })
}

fn fixed_string(data: &[u8]) -> String { let end = data.iter().position(|&b| b == 0).unwrap_or(data.len()); String::from_utf8_lossy(&data[..end]).into_owned() }
fn u32_at(data: &[u8], offset: usize) -> u32 { LittleEndian::read_u32(&data[offset..offset + 4]) }
fn u64_at(data: &[u8], offset: usize) -> u64 { LittleEndian::read_u64(&data[offset..offset + 8]) }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorBootBuilder {
    pub version: VendorBootVersion,
    pub page_size: u32,
    pub kernel_addr: u32,
    pub ramdisk_addr: u32,
    pub cmdline: String,
    pub tags_addr: u32,
    pub name: String,
    pub dtb_addr: u64,
    pub ramdisk: Vec<u8>,
    pub dtb: Vec<u8>,
    pub bootconfig: Vec<u8>,
    pub table_entries: Vec<VendorRamdiskTableEntry>,
}

impl Default for VendorBootBuilder {
    fn default() -> Self {
        Self {
            version: VendorBootVersion::V4,
            page_size: VENDOR_BOOT_PAGE_SIZE as u32,
            kernel_addr: 0x00000000,
            ramdisk_addr: 0x00000000,
            cmdline: String::new(),
            tags_addr: 0x00000000,
            name: String::new(),
            dtb_addr: 0x00000000,
            ramdisk: Vec::new(),
            dtb: Vec::new(),
            bootconfig: Vec::new(),
            table_entries: Vec::new(),
        }
    }
}

impl VendorBootBuilder {
    pub fn new(version: VendorBootVersion) -> Self {
        Self {
            version,
            ..Default::default()
        }
    }

    pub fn page_size(mut self, page_size: u32) -> Self {
        self.page_size = page_size;
        self
    }

    pub fn kernel_addr(mut self, addr: u32) -> Self {
        self.kernel_addr = addr;
        self
    }

    pub fn ramdisk_addr(mut self, addr: u32) -> Self {
        self.ramdisk_addr = addr;
        self
    }

    pub fn cmdline(mut self, cmdline: impl Into<String>) -> Self {
        self.cmdline = cmdline.into();
        self
    }

    pub fn tags_addr(mut self, addr: u32) -> Self {
        self.tags_addr = addr;
        self
    }

    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    pub fn dtb_addr(mut self, addr: u64) -> Self {
        self.dtb_addr = addr;
        self
    }

    pub fn ramdisk(mut self, ramdisk: Vec<u8>) -> Self {
        self.ramdisk = ramdisk;
        self
    }

    pub fn dtb(mut self, dtb: Vec<u8>) -> Self {
        self.dtb = dtb;
        self
    }

    pub fn bootconfig(mut self, bootconfig: Vec<u8>) -> Self {
        self.bootconfig = bootconfig;
        self
    }

    pub fn table_entries(mut self, entries: Vec<VendorRamdiskTableEntry>) -> Self {
        self.table_entries = entries;
        self
    }

    pub fn add_table_entry(mut self, entry: VendorRamdiskTableEntry) -> Self {
        self.table_entries.push(entry);
        self
    }

    pub fn build(&self) -> Result<Vec<u8>, VendorBootError> {
        if self.page_size == 0 {
            return Err(VendorBootError::InvalidPageSize(0));
        }

        let header_size = match self.version {
            VendorBootVersion::V3 => VENDOR_BOOT_HEADER_V3_SIZE,
            VendorBootVersion::V4 => VENDOR_BOOT_HEADER_V4_SIZE,
        };

        let page = self.page_size as usize;
        let align = |n: usize| (n + page - 1) / page * page;

        let table_size = if self.version == VendorBootVersion::V4 {
            self.table_entries.len() * VENDOR_RAMDISK_TABLE_ENTRY_SIZE
        } else {
            0
        };

        let mut image = vec![0u8; header_size];
        image[..8].copy_from_slice(&VENDOR_BOOT_MAGIC);

        let ver_num = match self.version {
            VendorBootVersion::V3 => 3u32,
            VendorBootVersion::V4 => 4u32,
        };
        image[8..12].copy_from_slice(&ver_num.to_le_bytes());
        image[12..16].copy_from_slice(&self.page_size.to_le_bytes());
        image[16..20].copy_from_slice(&self.kernel_addr.to_le_bytes());
        image[20..24].copy_from_slice(&self.ramdisk_addr.to_le_bytes());
        image[24..28].copy_from_slice(&(self.ramdisk.len() as u32).to_le_bytes());

        let cmdline_bytes = self.cmdline.as_bytes();
        let cmdline_len = cmdline_bytes.len().min(VENDOR_BOOT_CMDLINE_SIZE);
        image[28..28 + cmdline_len].copy_from_slice(&cmdline_bytes[..cmdline_len]);

        image[2076..2080].copy_from_slice(&self.tags_addr.to_le_bytes());

        let name_bytes = self.name.as_bytes();
        let name_len = name_bytes.len().min(VENDOR_BOOT_NAME_SIZE);
        image[2080..2080 + name_len].copy_from_slice(&name_bytes[..name_len]);

        image[2096..2100].copy_from_slice(&(header_size as u32).to_le_bytes());
        image[2100..2104].copy_from_slice(&(self.dtb.len() as u32).to_le_bytes());
        image[2104..2112].copy_from_slice(&self.dtb_addr.to_le_bytes());

        if self.version == VendorBootVersion::V4 {
            image[2112..2116].copy_from_slice(&(table_size as u32).to_le_bytes());
            image[2116..2120].copy_from_slice(&(self.table_entries.len() as u32).to_le_bytes());
            image[2120..2124].copy_from_slice(&(VENDOR_RAMDISK_TABLE_ENTRY_SIZE as u32).to_le_bytes());
            image[2124..2128].copy_from_slice(&(self.bootconfig.len() as u32).to_le_bytes());
        }

        // Header section padding
        image.resize(align(header_size), 0);

        // Ramdisk section
        image.extend_from_slice(&self.ramdisk);
        image.resize(align(image.len()), 0);

        // DTB section
        image.extend_from_slice(&self.dtb);
        image.resize(align(image.len()), 0);

        if self.version == VendorBootVersion::V4 {
            // Ramdisk Table section
            for entry in &self.table_entries {
                let mut raw = [0u8; VENDOR_RAMDISK_TABLE_ENTRY_SIZE];
                raw[..4].copy_from_slice(&entry.ramdisk_size.to_le_bytes());
                raw[4..8].copy_from_slice(&entry.ramdisk_offset.to_le_bytes());
                raw[8..12].copy_from_slice(&entry.ramdisk_type.to_le_bytes());
                let n = entry.ramdisk_name.as_bytes();
                raw[12..12 + n.len().min(VENDOR_RAMDISK_NAME_SIZE)].copy_from_slice(&n[..n.len().min(VENDOR_RAMDISK_NAME_SIZE)]);
                for (i, word) in entry.board_id.iter().enumerate() {
                    raw[44 + i * 4..48 + i * 4].copy_from_slice(&word.to_le_bytes());
                }
                image.extend_from_slice(&raw);
            }
            image.resize(align(image.len()), 0);

            // Bootconfig section
            image.extend_from_slice(&self.bootconfig);
            image.resize(align(image.len()), 0);
        }

        Ok(image)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_vendor_boot_v4_for_test(ramdisk: &[u8], dtb: &[u8], bootconfig: &[u8], entries: &[VendorRamdiskTableEntry]) -> Vec<u8> {
        VendorBootBuilder::new(VendorBootVersion::V4)
            .ramdisk(ramdisk.to_vec())
            .dtb(dtb.to_vec())
            .bootconfig(bootconfig.to_vec())
            .table_entries(entries.to_vec())
            .build()
            .unwrap()
    }

    #[test]
    fn vendor_boot_builder_v3_v4_roundtrip() {
        let v3_image = VendorBootBuilder::new(VendorBootVersion::V3)
            .ramdisk(b"v3_ramdisk".to_vec())
            .dtb(b"v3_dtb".to_vec())
            .cmdline("console=ttyMSM0")
            .build()
            .unwrap();

        let parsed_v3 = VendorBootImage::parse(&v3_image).unwrap();
        assert_eq!(parsed_v3.header.version, VendorBootVersion::V3);
        assert_eq!(parsed_v3.ramdisk(), b"v3_ramdisk");
        assert_eq!(parsed_v3.dtb(), b"v3_dtb");
        assert_eq!(parsed_v3.header.cmdline, "console=ttyMSM0");

        let entries = vec![VendorRamdiskTableEntry::new(b"platform", 3, 1)];
        let v4_image = VendorBootBuilder::new(VendorBootVersion::V4)
            .ramdisk(b"v4_ramdisk".to_vec())
            .dtb(b"v4_dtb".to_vec())
            .bootconfig(b"bootconfig_data".to_vec())
            .table_entries(entries.clone())
            .build()
            .unwrap();

        let parsed_v4 = VendorBootImage::parse(&v4_image).unwrap();
        assert_eq!(parsed_v4.header.version, VendorBootVersion::V4);
        assert_eq!(parsed_v4.bootconfig(), b"bootconfig_data");
        assert_eq!(parsed_v4.entries(), entries.as_slice());
    }
    #[test]
    fn v4_layout_and_table_roundtrip() {
        let entries = vec![VendorRamdiskTableEntry::new(b"platform", 3, 1), VendorRamdiskTableEntry::new(b"recovery", 5, 2)];
        let image = build_vendor_boot_v4_for_test(b"ramdisk", b"dtb", b"bootconfig", &entries);
        let parsed = VendorBootImage::parse(&image).unwrap();
        assert_eq!(parsed.header.version, VendorBootVersion::V4); assert_eq!(parsed.header.vendor_ramdisk_size, 7); assert_eq!(parsed.entries(), entries.as_slice());
        assert_eq!(parsed.ramdisk(), b"ramdisk"); assert_eq!(parsed.dtb(), b"dtb"); assert_eq!(parsed.bootconfig(), b"bootconfig"); assert_eq!(parsed.section_offsets().unwrap().table, 12288);
    }
    #[test]
    fn rejects_duplicate_names_and_out_of_bounds_entries() {
        let entries = vec![VendorRamdiskTableEntry::new(b"same", 3, 0), VendorRamdiskTableEntry::new(b"same", 4, 0)];
        let image = build_vendor_boot_v4_for_test(b"ramdisk", b"", b"", &entries); assert!(matches!(VendorBootImage::parse(&image), Err(VendorBootError::DuplicateRamdiskName { .. })));
        let mut image = build_vendor_boot_v4_for_test(b"ramdisk", b"", b"", &[VendorRamdiskTableEntry::new(b"one", 99, 0)]); image[8192..8196].copy_from_slice(&99u32.to_le_bytes());
        assert!(matches!(VendorBootImage::parse(&image), Err(VendorBootError::RamdiskEntryOutOfBounds { .. })));
    }
    #[test]
    fn rejects_unsupported_entry_size_and_zero_page_size() {
        let mut image = build_vendor_boot_v4_for_test(
            b"ramdisk", b"", b"", &[VendorRamdiskTableEntry::new(b"one", 7, 0)],
        );
        image[2120..2124].copy_from_slice(&32u32.to_le_bytes());
        assert!(matches!(VendorBootImage::parse(&image), Err(VendorBootError::UnsupportedTableEntrySize(32))));
        image[2120..2124].copy_from_slice(&(VENDOR_RAMDISK_TABLE_ENTRY_SIZE as u32).to_le_bytes());
        image[12..16].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(VendorBootImage::parse(&image), Err(VendorBootError::InvalidPageSize(0))));
    }

    #[test]
    fn named_repack_shrinks_fragment_and_updates_following_offset() {
        let first = VendorRamdiskTableEntry::new(b"one", 3, 1);
        let mut second = VendorRamdiskTableEntry::new(b"two", 4, 2);
        second.ramdisk_offset = 3;
        second.board_id[7] = 0xdead_beef;
        let image = build_vendor_boot_v4_for_test(
            b"abcDEFG", b"dtb", b"config", &[first, second.clone()],
        );

        let new = repack_vendor_ramdisk(&image, "one", b"a", None).unwrap();
        let parsed = VendorBootImage::parse(&new).unwrap();
        assert_eq!(new.len(), image.len());
        assert_eq!(parsed.ramdisk(), b"aDEFG");
        assert_eq!(parsed.dtb(), b"dtb");
        assert_eq!(parsed.bootconfig(), b"config");
        assert_eq!(parsed.entries()[0].ramdisk_size, 1);
        second.ramdisk_offset = 1;
        assert_eq!(parsed.entries()[1], second);
    }

    #[test]
    fn repack_refuses_to_overlap_partition_footer() {
        let page = VENDOR_BOOT_PAGE_SIZE;
        let mut image = VendorBootBuilder::new(VendorBootVersion::V3)
            .ramdisk(b"original".to_vec()).build().unwrap();
        image.resize(3 * page, 0);
        let footer = image.len() - 64;
        image[footer..footer + 4].copy_from_slice(b"AVBf");
        let large = vec![3; page + 1];
        assert!(matches!(
            repack_vendor_ramdisk(&image, "default", &large, None),
            Err(VendorBootError::RepackDoesNotFit { needed, capacity })
                if needed == 3 * page && capacity == footer
        ));

        image[footer..].fill(0);
        let new = repack_vendor_ramdisk(&image, "default", &large, None).unwrap();
        assert_eq!(new.len(), 3 * page);
        assert_eq!(VendorBootImage::parse(&new).unwrap().ramdisk(), large);
    }
}
