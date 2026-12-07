//! Read the legacy Bolt selector bucket before Meow opens its JSON store.
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Write},
    path::Path,
};

const CACHE_LIMIT: u64 = 128 * 1024 * 1024;
const HEADER: usize = 16;
const ELEMENT: usize = 16;
const BRANCH: u16 = 1;
const LEAF: u16 = 2;
const META: u16 = 4;
const BUCKET: u32 = 1;

pub fn migrate(runtime: &Path) -> Result<bool> {
    let destination = runtime.join("selector-cache.json");
    if destination.try_exists()? {
        return Ok(false);
    }
    let old = match File::open(runtime.join("cache.db")) {
        Ok(old) => old,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let metadata = old.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= CACHE_LIMIT,
        "旧内核缓存文件类型或大小无效"
    );
    // Work on a snapshot without acquiring the legacy engine's database lock.
    let mut snapshot = Vec::new();
    let size = old.take(CACHE_LIMIT + 1).read_to_end(&mut snapshot)?;
    ensure!(size as u64 <= CACHE_LIMIT, "旧内核缓存文件过大");
    let choices = selected(&snapshot).context("无法读取旧内核选择缓存")?;
    if choices.is_empty() {
        return Ok(false);
    }
    let mut file = tempfile::NamedTempFile::new_in(runtime)?;
    file.write_all(&serde_json::to_vec(&choices)?)?;
    file.as_file().sync_all()?;
    match file.into_temp_path().persist_noclobber(&destination) {
        Ok(()) => Ok(true),
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error.error.into()),
    }
}

fn selected(data: &[u8]) -> Result<BTreeMap<String, String>> {
    let meta = (10..=16)
        .flat_map(|shift| {
            let size = 1 << shift;
            [read_meta(data, size, 0), read_meta(data, size, size)]
                .into_iter()
                .flatten()
        })
        .max_by_key(|meta| meta.txid)
        .context("无有效缓存元页")?;
    let bolt = Bolt { data, meta };
    let mut catalog_entry = None;
    bolt.visit(meta.root, None, |flags, key, value| {
        if flags == BUCKET && key == b"selected" {
            catalog_entry = Some(value);
        }
    })?;
    let mut choices = BTreeMap::new();
    if let Some(bucket) = catalog_entry {
        let root = u64::from_le_bytes(read(bucket, 0).context("选择缓存根页无效")?);
        bolt.visit(root, bucket.get(16..), |flags, key, value| {
            if flags == 0
                && let (Ok(group), Ok(node)) =
                    (std::str::from_utf8(key), std::str::from_utf8(value))
                && !group.is_empty()
                && !node.is_empty()
            {
                choices.insert(group.to_owned(), node.to_owned());
            }
        })?;
    }
    Ok(choices)
}

#[derive(Clone, Copy)]
struct Meta {
    size: usize,
    root: u64,
    upper: u64,
    txid: u64,
}

fn read_meta(data: &[u8], size: usize, offset: usize) -> Option<Meta> {
    if u64::from_le_bytes(read(data, offset)?) != (offset / size) as u64
        || u16::from_le_bytes(read(data, offset + 8)?) != META
    {
        return None;
    }
    let meta = data.get(offset + HEADER..offset + HEADER + 64)?;
    if u32::from_le_bytes(read(meta, 0)?) != 0xed0cdaed
        || u32::from_le_bytes(read(meta, 4)?) != 2
        || u32::from_le_bytes(read(meta, 8)?) as usize != size
        || u64::from_le_bytes(read(meta, 56)?) != fnv1a(&meta[..56])
    {
        return None;
    }
    Some(Meta {
        size,
        root: u64::from_le_bytes(read(meta, 16)?),
        upper: u64::from_le_bytes(read(meta, 40)?),
        txid: u64::from_le_bytes(read(meta, 48)?),
    })
}

fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
    })
}

fn read<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

struct Bolt<'a> {
    data: &'a [u8],
    meta: Meta,
}

impl<'a> Bolt<'a> {
    fn page(&self, id: u64) -> Result<&'a [u8]> {
        ensure!(id > 1 && id < self.meta.upper, "缓存页编号无效");
        let offset = usize::try_from(id)?
            .checked_mul(self.meta.size)
            .context("缓存页偏移无效")?;
        let header = self.data.get(offset..).context("缓存页偏移越界")?;
        ensure!(
            u64::from_le_bytes(read(header, 0).context("缓存页头无效")?) == id,
            "缓存页编号不匹配"
        );
        let overflow = u32::from_le_bytes(read(header, 12).context("缓存页过短")?) as usize;
        let size = overflow
            .checked_add(1)
            .and_then(|pages| pages.checked_mul(self.meta.size))
            .context("缓存页长度无效")?;
        header.get(..size).context("缓存页越界")
    }

    fn visit(
        &self,
        root: u64,
        inline: Option<&'a [u8]>,
        mut item: impl FnMut(u32, &'a [u8], &'a [u8]),
    ) -> Result<()> {
        if root == 0 {
            return visit_leaf(inline.context("缓存内联页缺失")?, item);
        }
        let mut pending = vec![root];
        let mut seen = BTreeSet::new();
        while let Some(id) = pending.pop() {
            ensure!(seen.insert(id), "缓存页存在重复引用");
            let page = self.page(id)?;
            match u16::from_le_bytes(read(page, 8).context("缓存页标志缺失")?) {
                LEAF => visit_leaf(page, &mut item)?,
                BRANCH => {
                    let elements = element_area(page)?;
                    for branch in elements.as_chunks::<ELEMENT>().0 {
                        let child = u64::from_le_bytes(read(branch, 8).context("缓存子页无效")?);
                        ensure!(child > 1 && child < self.meta.upper, "缓存子页编号越界");
                        pending.push(child);
                    }
                }
                _ => anyhow::bail!("缓存页类型无效"),
            }
        }
        Ok(())
    }
}

fn element_area(page: &[u8]) -> Result<&[u8]> {
    let count = u16::from_le_bytes(read(page, 10).context("缓存项数量缺失")?) as usize;
    page.get(HEADER..HEADER + count * ELEMENT)
        .context("缓存项越界")
}

fn visit_leaf<'a>(page: &'a [u8], mut item: impl FnMut(u32, &'a [u8], &'a [u8])) -> Result<()> {
    ensure!(
        read(page, 8).map(u16::from_le_bytes) == Some(LEAF),
        "缓存叶页无效"
    );
    let elements = element_area(page)?;
    for (index, element) in elements.as_chunks::<ELEMENT>().0.iter().enumerate() {
        let field = |offset| {
            read(element, offset)
                .map(u32::from_le_bytes)
                .context("缓存项字段无效")
        };
        let flags = field(0)?;
        let start = (HEADER + index * ELEMENT)
            .checked_add(field(4)? as usize)
            .context("缓存项偏移无效")?;
        let key_end = start
            .checked_add(field(8)? as usize)
            .context("缓存键长度无效")?;
        let value_end = key_end
            .checked_add(field(12)? as usize)
            .context("缓存值长度无效")?;
        ensure!(start >= HEADER + elements.len(), "缓存项覆盖页头");
        let key = page.get(start..key_end).context("缓存键越界")?;
        let value = page.get(key_end..value_end).context("缓存值越界")?;
        item(flags, key, value);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(id: u64, flags: u32, key: &[u8], value: &[u8]) -> Vec<u8> {
        let mut page = vec![0; 32];
        page[..8].copy_from_slice(&id.to_le_bytes());
        page[8..10].copy_from_slice(&LEAF.to_le_bytes());
        page[10..12].copy_from_slice(&1u16.to_le_bytes());
        page[16..20].copy_from_slice(&flags.to_le_bytes());
        page[20..24].copy_from_slice(&16u32.to_le_bytes());
        page[24..28].copy_from_slice(&(key.len() as u32).to_le_bytes());
        page[28..32].copy_from_slice(&(value.len() as u32).to_le_bytes());
        page.extend(key);
        page.extend(value);
        page
    }

    fn old_cache(inline: bool) -> Vec<u8> {
        const PAGE: usize = 4096;
        let mut data = vec![0; 5 * PAGE];
        let (meta_pages, _) = data[..2 * PAGE].as_chunks_mut::<PAGE>();
        for (index, page) in meta_pages.iter_mut().enumerate() {
            page[..8].copy_from_slice(&(index as u64).to_le_bytes());
            page[8..10].copy_from_slice(&META.to_le_bytes());
            page[16..20].copy_from_slice(&0xed0cdaedu32.to_le_bytes());
            page[20..24].copy_from_slice(&2u32.to_le_bytes());
            page[24..28].copy_from_slice(&(PAGE as u32).to_le_bytes());
            page[32..40].copy_from_slice(&3u64.to_le_bytes());
            page[56..64].copy_from_slice(&5u64.to_le_bytes());
            page[64..72].copy_from_slice(&((index + 1) as u64).to_le_bytes());
            let checksum = fnv1a(&page[16..72]);
            page[72..80].copy_from_slice(&checksum.to_le_bytes());
        }
        let mut bucket = vec![0; 16];
        let entries = leaf(if inline { 0 } else { 4 }, 0, "策略".as_bytes(), b"node-b");
        if inline {
            bucket.extend(entries);
        } else {
            bucket[..8].copy_from_slice(&4u64.to_le_bytes());
            data[4 * PAGE..4 * PAGE + entries.len()].copy_from_slice(&entries);
        }
        let catalog = leaf(3, BUCKET, b"selected", &bucket);
        data[3 * PAGE..3 * PAGE + catalog.len()].copy_from_slice(&catalog);
        data
    }

    #[test]
    fn imports_inline_and_regular_legacy_selections_without_overwriting_the_new_store() {
        for inline in [true, false] {
            let directory = tempfile::tempdir().unwrap();
            let old = directory.path().join("cache.db");
            let new = directory.path().join("selector-cache.json");
            assert!(!migrate(directory.path()).unwrap());
            let legacy = old_cache(inline);
            std::fs::write(&old, &legacy).unwrap();
            assert!(migrate(directory.path()).unwrap());
            let imported: BTreeMap<String, String> =
                serde_json::from_slice(&std::fs::read(&new).unwrap()).unwrap();
            assert_eq!(imported, BTreeMap::from([("策略".into(), "node-b".into())]));
            std::fs::write(&new, b"{}").unwrap();
            assert!(!migrate(directory.path()).unwrap());
            assert_eq!(std::fs::read(&new).unwrap(), b"{}");
            assert_eq!(std::fs::read(&old).unwrap(), legacy);
        }
    }

    #[test]
    fn rejects_truncated_pages_without_emitting_a_migration() {
        assert!(selected(&old_cache(false)[..4 * 4096]).is_err());
    }
}
