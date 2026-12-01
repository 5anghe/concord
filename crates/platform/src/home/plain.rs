use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

use super::{ReplaceError, invalid, settle, sync_parent_dir};

pub(super) fn open_read(confined: &Path) -> io::Result<File> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(confined)?
    };
    #[cfg(not(unix))]
    let file = File::open(confined)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("not a regular file"));
    }
    #[cfg(unix)]
    super::secure::clear_nonblock(&file)?;
    Ok(file)
}

pub(super) fn write_file(
    confined: &Path,
    temp: &OsStr,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), ReplaceError> {
    let kept = ReplaceError::Kept;
    let parent = confined
        .parent()
        .ok_or_else(|| kept(invalid("path has no parent")))?;
    std::fs::create_dir_all(parent).map_err(kept)?;
    let temp_path = parent.join(temp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_path)
        .map_err(kept)?;
    let written = fill(&mut file).and_then(|()| file.sync_all());
    drop(file);
    let renamed = written.and_then(|()| std::fs::rename(&temp_path, confined));
    let discard = || drop(std::fs::remove_file(&temp_path));
    settle(renamed, discard, || sync_parent_dir(parent))
}
