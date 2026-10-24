//! Bounded tree traversal and streamed tar archives. Links and special files are never followed.
use crate::{
    files::{self, Control, Phase, Progress},
    Error, Result,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};

pub const MAX_ENTRIES: usize = 10_000;
pub const MAX_EXPANDED: u64 = 16 * 1024 * 1024 * 1024;
fn invalid(message: &str) -> Error {
    Error::Invalid(message.into())
}

pub fn relative(path: &Path) -> Result<()> {
    let text = path
        .to_str()
        .ok_or_else(|| invalid("UTF-8 paths required"))?;
    if text.is_empty()
        || text.len() > 4096
        || text.contains(['\\', ':'])
        || path.components().count() > 64
        || !path
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(invalid("unsafe relative archive/tree path"));
    }
    Ok(())
}

#[derive(Serialize)]
pub struct Entry {
    pub relative: PathBuf,
    pub directory: bool,
    pub bytes: u64,
}

pub fn scan(root: &Path, control: &Control) -> Result<Vec<Entry>> {
    if !root.symlink_metadata()?.is_dir() {
        return Err(invalid("select a real directory, not a link"));
    }
    fn visit(
        root: &Path,
        path: &Path,
        entries: &mut Vec<Entry>,
        total: &mut u64,
        discovered: &mut usize,
        control: &Control,
    ) -> Result<()> {
        control.check()?;
        let mut children = Vec::new();
        for child in fs::read_dir(path)? {
            control.check()?;
            if *discovered >= MAX_ENTRIES {
                return Err(invalid("tree entry limit (10000)"));
            }
            *discovered += 1;
            children.push(child?.path());
        }
        children.sort();
        for child in children {
            control.check()?;
            let name = child
                .strip_prefix(root)
                .map_err(|_| invalid("tree path"))?
                .to_owned();
            relative(&name)?;
            let metadata = child.symlink_metadata()?;
            if !metadata.is_dir() && !metadata.is_file() {
                return Err(invalid(
                    "links and special files are not supported in trees",
                ));
            }
            if entries.len() >= MAX_ENTRIES {
                return Err(invalid("tree entry limit (10000)"));
            }
            *total = total
                .checked_add(if metadata.is_file() {
                    metadata.len()
                } else {
                    0
                })
                .ok_or(Error::TooLarge)?;
            if *total > MAX_EXPANDED {
                return Err(Error::TooLarge);
            }
            entries.push(Entry {
                relative: name,
                directory: metadata.is_dir(),
                bytes: metadata.len(),
            });
            if metadata.is_dir() {
                visit(root, &child, entries, total, discovered, control)?;
            }
        }
        Ok(())
    }
    let mut entries = Vec::new();
    visit(root, root, &mut entries, &mut 0, &mut 0, control)?;
    Ok(entries)
}

/// Create only real, private directories underneath an existing output root.
pub fn directories(root: &Path, names: &[PathBuf]) -> Result<()> {
    if !root.symlink_metadata()?.is_dir() {
        return Err(invalid("output root must be a real directory"));
    }
    for name in names {
        relative(name)?;
        let mut current = root.to_owned();
        for part in name.components() {
            current.push(part);
            match current.symlink_metadata() {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => return Err(invalid("output parent is a link or not a directory")),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    crate::private_directory(&current)?
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(())
}

pub fn fingerprint(path: &Path, control: &Control) -> Result<String> {
    fn add_file(path: &Path, digest: &mut Sha256, control: &Control) -> Result<()> {
        if !path.symlink_metadata()?.is_file() {
            return Err(invalid("source is a link or not a regular file"));
        }
        let mut file = File::open(path)?;
        let mut buffer = [0; 65536];
        loop {
            control.check()?;
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            digest.update(&buffer[..count]);
        }
        Ok(())
    }
    let mut digest = Sha256::new();
    if path.symlink_metadata()?.is_dir() {
        digest.update(b"azrem-tree-v1");
        for entry in scan(path, control)? {
            let name = entry
                .relative
                .to_str()
                .ok_or_else(|| invalid("UTF-8 path"))?;
            digest.update((name.len() as u64).to_le_bytes());
            digest.update(name.as_bytes());
            digest.update([u8::from(entry.directory)]);
            if !entry.directory {
                digest.update(entry.bytes.to_le_bytes());
                add_file(&path.join(entry.relative), &mut digest, control)?;
            }
        }
    } else {
        digest.update(b"azrem-file-v1");
        add_file(path, &mut digest, control)?;
    }
    Ok(format!("{:x}", digest.finalize()))
}

struct Tracked<'a, R, F> {
    reader: R,
    control: &'a Control,
    progress: &'a mut F,
    bytes: &'a mut u64,
    total: u64,
}
impl<R: Read, F: FnMut(Progress)> Read for Tracked<'_, R, F> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.control.is_cancelled() {
            return Err(std::io::Error::other("cancelled"));
        }
        let count = self.reader.read(buffer)?;
        *self.bytes += count as u64;
        (self.progress)(Progress {
            input_bytes: *self.bytes,
            total_bytes: self.total,
            output_bytes: 0,
            phase: Phase::Processing,
        });
        Ok(count)
    }
}

enum ArchiveWriter<'a> {
    Plain(&'a mut File),
    Gzip(Box<flate2::write::GzEncoder<&'a mut File>>),
}
impl Write for ArchiveWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(writer) => writer.write(bytes),
            Self::Gzip(writer) => writer.write(bytes),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(writer) => writer.flush(),
            Self::Gzip(writer) => writer.flush(),
        }
    }
}
impl ArchiveWriter<'_> {
    fn finish(self) -> std::io::Result<()> {
        match self {
            Self::Plain(writer) => writer.flush(),
            Self::Gzip(writer) => writer.finish().map(|_| ()),
        }
    }
}

pub fn create(
    source: &Path,
    destination: &Path,
    control: &Control,
    mut progress: impl FnMut(Progress),
) -> Result<()> {
    files::check_destination(destination)?;
    let entries = scan(source, control)?;
    if entries.len() >= MAX_ENTRIES {
        return Err(invalid("archive entry limit includes the root directory"));
    }
    let prefix = PathBuf::from(
        source
            .file_name()
            .ok_or_else(|| invalid("directory needs a name"))?,
    );
    relative(&prefix)?;
    let metadata_entries = usize::from(prefix.to_string_lossy().len() > 100)
        + entries
            .iter()
            .filter(|entry| prefix.join(&entry.relative).to_string_lossy().len() > 100)
            .count();
    if entries.len() + 1 + metadata_entries > MAX_ENTRIES {
        return Err(invalid("archive metadata entry limit"));
    }
    let total = entries
        .iter()
        .filter(|entry| !entry.directory)
        .map(|entry| entry.bytes)
        .sum();
    if files::destination_parent(destination)
        .canonicalize()?
        .starts_with(source.canonicalize()?)
    {
        return Err(invalid("archive destination must be outside source tree"));
    }
    let mut temporary = control.temporary(destination)?;
    let gzip = destination
        .extension()
        .is_some_and(|extension| extension == "gz");
    let writer = if gzip {
        ArchiveWriter::Gzip(Box::new(flate2::write::GzEncoder::new(
            temporary.as_file_mut(),
            flate2::Compression::default(),
        )))
    } else {
        ArchiveWriter::Plain(temporary.as_file_mut())
    };
    let mut archive = tar::Builder::new(writer);
    let mut bytes = 0;
    for entry in std::iter::once(Entry {
        relative: PathBuf::new(),
        directory: true,
        bytes: 0,
    })
    .chain(entries)
    {
        control.check()?;
        let path = source.join(&entry.relative);
        let metadata = path.symlink_metadata()?;
        if metadata.is_dir() != entry.directory
            || (!metadata.is_dir() && (!metadata.is_file() || metadata.len() != entry.bytes))
        {
            return Err(invalid("tree changed during archiving"));
        }
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(if entry.directory {
            tar::EntryType::Directory
        } else {
            tar::EntryType::Regular
        });
        header.set_mode(if entry.directory { 0o700 } else { 0o600 });
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_size(if entry.directory { 0 } else { entry.bytes });
        header.set_cksum();
        let name = prefix.join(&entry.relative);
        relative(&name)?;
        if entry.directory {
            archive.append_data(&mut header, name, std::io::empty())?;
        } else {
            archive.append_data(
                &mut header,
                name,
                Tracked {
                    reader: File::open(path)?,
                    control,
                    progress: &mut progress,
                    bytes: &mut bytes,
                    total,
                },
            )?;
        }
    }
    archive.into_inner()?.finish()?;
    control.check()?;
    progress(Progress {
        input_bytes: bytes,
        total_bytes: total,
        output_bytes: temporary.as_file().metadata()?.len(),
        phase: Phase::Publishing,
    });
    control.publish(temporary, destination)
}

pub fn extract(
    source: &Path,
    destination: &Path,
    control: &Control,
    mut progress: impl FnMut(Progress),
) -> Result<()> {
    files::check_destination(destination)?;
    if !source.symlink_metadata()?.is_file() {
        return Err(invalid("archive must be a regular file"));
    }
    let mut magic = [0; 2];
    File::open(source)?.read_exact(&mut magic)?;
    let mut bytes = 0;
    let input = Tracked {
        reader: File::open(source)?,
        control,
        progress: &mut progress,
        bytes: &mut bytes,
        total: source.metadata()?.len(),
    };
    let reader: Box<dyn Read + '_> = if magic == [0x1f, 0x8b] {
        Box::new(flate2::read::MultiGzDecoder::new(input))
    } else {
        Box::new(input)
    };
    let mut archive = tar::Archive::new(reader);
    let temporary = control.temporary_directory(destination)?;
    let mut names = BTreeSet::new();
    let mut expanded = 0u64;
    let mut long_name = None;
    for (index, entry) in archive.entries()?.raw(true).enumerate() {
        control.check()?;
        if index >= MAX_ENTRIES {
            return Err(invalid("archive entry limit (10000)"));
        }
        let mut entry = entry?;
        let kind = entry.header().entry_type();
        if kind.is_gnu_longname() {
            if long_name.is_some() || entry.size() > 4097 {
                return Err(invalid("invalid or oversized GNU long name"));
            }
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            if bytes.last() == Some(&0) {
                bytes.pop();
            }
            let name = PathBuf::from(
                String::from_utf8(bytes).map_err(|_| invalid("UTF-8 archive names required"))?,
            );
            relative(&name)?;
            long_name = Some(name);
            continue;
        }
        let name = match long_name.take() {
            Some(name) => name,
            None => entry.path()?.into_owned(),
        };
        relative(&name)?;
        if !names.insert(name.clone()) {
            return Err(invalid("duplicate archive entry"));
        }
        if !kind.is_file() && !kind.is_dir() {
            return Err(invalid(
                "archive links, devices and special entries are refused",
            ));
        }
        if kind.is_dir() && entry.size() != 0 {
            return Err(invalid("invalid directory size"));
        }
        expanded = expanded.checked_add(entry.size()).ok_or(Error::TooLarge)?;
        if expanded > MAX_EXPANDED {
            return Err(Error::TooLarge);
        }
        let parent = name.parent().filter(|path| !path.as_os_str().is_empty());
        if let Some(parent) = parent {
            directories(temporary.path(), &[parent.to_owned()])?;
        }
        let target = temporary.path().join(&name);
        if kind.is_dir() {
            directories(temporary.path(), &[name])?;
        } else {
            if target.symlink_metadata().is_ok() {
                return Err(invalid("archive file/directory collision"));
            }
            let mut output = tempfile::NamedTempFile::new_in(files::destination_parent(&target))?;
            let mut buffer = [0; 65536];
            loop {
                control.check()?;
                let count = entry.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                output.write_all(&buffer[..count])?;
            }
            output.as_file().sync_all()?;
            output
                .persist_noclobber(target)
                .map_err(|error| error.error)?;
        }
    }
    if long_name.is_some() {
        return Err(invalid("orphan archive long name"));
    }
    // Consume the underlying stream too, including gzip trailer/checksum, before publication.
    let mut reader = archive.into_inner();
    let mut buffer = [0; 65536];
    let mut trailing = 0u64;
    loop {
        control.check()?;
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        trailing += count as u64;
        if trailing > 1024 * 1024 || buffer[..count].iter().any(|byte| *byte != 0) {
            return Err(invalid("unexpected trailing archive data"));
        }
    }
    drop(reader);
    for entry in scan(temporary.path(), control)? {
        if entry.directory {
            File::open(temporary.path().join(entry.relative))?.sync_all()?;
        }
    }
    File::open(temporary.path())?.sync_all()?;
    progress(Progress {
        input_bytes: bytes,
        total_bytes: source.metadata()?.len(),
        output_bytes: expanded,
        phase: Phase::Publishing,
    });
    control.publish_directory(temporary, destination)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn archives_preserve_tree_empty_directories_and_bytes_without_overwrite() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("dossier avec espaces");
        fs::create_dir_all(source.join("sous/vide")).unwrap();
        fs::write(source.join("sous/écrit.bin"), [0, 255, 3]).unwrap();
        let long = "x".repeat(120);
        fs::create_dir(source.join(&long)).unwrap();
        fs::write(source.join(&long).join("data"), b"long name").unwrap();
        for suffix in ["tar", "tar.gz"] {
            let archive = temp.path().join(format!("test.{suffix}"));
            create(&source, &archive, &Control::default(), |_| {}).unwrap();
            let output = temp.path().join(format!("out-{suffix}"));
            extract(&archive, &output, &Control::default(), |_| {}).unwrap();
            assert_eq!(
                fs::read(output.join("dossier avec espaces/sous/écrit.bin")).unwrap(),
                [0, 255, 3]
            );
            assert!(output.join("dossier avec espaces/sous/vide").is_dir());
            assert_eq!(
                fs::read(output.join("dossier avec espaces").join(&long).join("data")).unwrap(),
                b"long name"
            );
            assert!(extract(&archive, &output, &Control::default(), |_| {}).is_err());
        }
    }
    #[test]
    fn unsafe_paths_links_and_cancelled_archives_are_refused() {
        for path in [
            "../outside",
            "/absolute",
            "a/../../escape",
            "C:/drive",
            "a\\b",
        ] {
            assert!(relative(Path::new(path)).is_err());
        }
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("bad.tar");
        let mut builder = tar::Builder::new(File::create(&input).unwrap());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        header.set_cksum();
        builder
            .append_link(&mut header, "link", "/etc/passwd")
            .unwrap();
        builder.finish().unwrap();
        drop(builder);
        let output = temp.path().join("out");
        assert!(extract(&input, &output, &Control::default(), |_| {}).is_err());
        assert!(!output.exists());
        let control = Control::default();
        control.cancel();
        assert!(create(
            temp.path(),
            &temp.path().join("cancel.tar"),
            &control,
            |_| {}
        )
        .is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/passwd", temp.path().join("link")).unwrap();
            assert!(scan(temp.path(), &Control::default()).is_err());
        }
    }

    #[test]
    fn archive_traversal_size_bombs_and_bad_gzip_trailers_never_publish() {
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("hostile.tar");
        let output = temp.path().join("out");
        let mut header = tar::Header::new_gnu();
        header.set_path("safe").unwrap();
        header.set_mode(0o600);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(1);
        header.as_mut_bytes()[..100].fill(0);
        header.as_mut_bytes()[..10].copy_from_slice(b"../outside");
        header.set_cksum();
        let mut bytes = header.as_bytes().to_vec();
        bytes.extend([0; 1536]);
        fs::write(&input, &bytes).unwrap();
        assert!(extract(&input, &output, &Control::default(), |_| {}).is_err());
        assert!(!output.exists() && !temp.path().join("outside").exists());
        header.set_path("large").unwrap();
        header.set_size(MAX_EXPANDED + 1);
        header.set_cksum();
        let mut bytes = header.as_bytes().to_vec();
        bytes.extend([0; 1536]);
        fs::write(&input, &bytes).unwrap();
        assert!(extract(&input, &output, &Control::default(), |_| {}).is_err());
        assert!(!output.exists());
        let source = temp.path().join("folder");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("data"), b"gzip checksum").unwrap();
        let gzip = temp.path().join("good.tar.gz");
        create(&source, &gzip, &Control::default(), |_| {}).unwrap();
        let mut bytes = fs::read(&gzip).unwrap();
        let position = bytes.len() - 8;
        bytes[position] ^= 1;
        fs::write(&gzip, bytes).unwrap();
        assert!(extract(&gzip, &output, &Control::default(), |_| {}).is_err());
        assert!(!output.exists());
    }
}
