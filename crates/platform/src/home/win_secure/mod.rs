mod acl;
mod remove;

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

pub(super) use self::remove::{list_children_with_type, remove_dir, remove_dir_all};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DELETE_ON_CLOSE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_RENAME_INFORMATION_0,
    FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS, FILE_SYNCHRONOUS_IO_NONALERT,
    FileRenameInformation, FileRenameInformationEx, NtCreateFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, HANDLE,
    INVALID_HANDLE_VALUE, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, STATUS_INVALID_PARAMETER,
    STATUS_NOT_SUPPORTED, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FileAttributeTagInfo,
    FileDispositionInfo, FileDispositionInfoEx, GetFileInformationByHandle,
    GetFileInformationByHandleEx, OPEN_EXISTING, READ_CONTROL, SYNCHRONIZE,
    SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, IO_STATUS_BLOCK_0};

use self::acl::{handle_owner_sid, handle_security, query_process_identity};
use super::win_policy::{
    OWNER_SID_ENV, is_allowed_file_owner, is_name_surrogate_reparse_tag, is_valid_root_security,
    parse_owner_sid,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RootIdentity {
    pub volume_serial: u32,
    pub file_index: u64,
}

impl RootIdentity {
    fn from_info(info: &BY_HANDLE_FILE_INFORMATION) -> Self {
        Self {
            volume_serial: info.dwVolumeSerialNumber,
            file_index: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum OwnerSidConfig {
    Unset,
    Valid(String),
    Invalid,
    DetectFailed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Guard {
    process_user: String,
    process_default_owner: String,
    owner_sid: OwnerSidConfig,
    root_owner: Option<String>,
    root_id: Option<RootIdentity>,
}

fn permission_denied(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.to_string())
}

fn is_name_surrogate_handle(handle: &OwnedHandle, attributes: u32) -> io::Result<bool> {
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(false);
    }
    let mut info: FILE_ATTRIBUTE_TAG_INFO =
        // SAFETY: `FILE_ATTRIBUTE_TAG_INFO` is a plain-old-data Win32 struct.
        unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is open and `info` matches `FileAttributeTagInfo`.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw_handle(),
            FileAttributeTagInfo,
            (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Ok(true);
    }
    Ok(is_name_surrogate_reparse_tag(
        info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
        info.ReparseTag,
    ))
}

fn nt_error(status: i32) -> io::Error {
    // SAFETY: `RtlNtStatusToDosError` is a pure status-code mapping function.
    let dos = unsafe { RtlNtStatusToDosError(status) };
    io::Error::from_raw_os_error(dos as i32)
}

fn wide_null(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn single_component_wide(name: &OsStr) -> io::Result<Vec<u16>> {
    let wide: Vec<u16> = name.encode_wide().collect();
    if wide.is_empty()
        || wide
            .iter()
            .any(|&u| u == 0 || u == u16::from(b'\\') || u == u16::from(b'/'))
    {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    Ok(wide)
}

fn split_name(names: &[OsString]) -> io::Result<(&[OsString], &OsString)> {
    match names.split_last() {
        Some((name, parents)) => Ok((parents, name)),
        None => Err(io::Error::from(io::ErrorKind::InvalidInput)),
    }
}

fn file_info(handle: &OwnedHandle) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info: BY_HANDLE_FILE_INFORMATION =
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain-old-data Win32 struct.
        unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is open and `info` is a valid writable output struct.
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

fn open_root_no_reparse(path: &Path, access: u32) -> io::Result<OwnedHandle> {
    let wide = wide_null(path);
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
    // SAFETY: `wide` is NUL-terminated; the returned handle is checked before wrapping.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            share,
            null(),
            OPEN_EXISTING,
            flags,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh handle returned by `CreateFileW`.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn nt_create_relative(
    dir: &OwnedHandle,
    name: &OsStr,
    desired_access: u32,
    disposition: u32,
    create_options: u32,
) -> io::Result<OwnedHandle> {
    let mut wide = single_component_wide(name)?;
    let byte_len = u16::try_from(wide.len().saturating_mul(size_of::<u16>()))
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let unicode = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: wide.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: dir.as_raw_handle(),
        ObjectName: &unicode,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut io_status = IO_STATUS_BLOCK {
        Anonymous: IO_STATUS_BLOCK_0 { Status: 0 },
        Information: 0,
    };
    let mut handle: HANDLE = null_mut();
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let options = create_options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;
    // SAFETY: `dir` is open, `unicode` borrows `wide` for the duration of the call, and on
    // `status >= 0` the kernel returns a fresh handle owned by `OwnedHandle`.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            desired_access,
            &attributes,
            &mut io_status,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            options,
            null(),
            0,
        )
    };
    if status < 0 {
        return Err(nt_error(status));
    }
    // SAFETY: `NtCreateFile` succeeded and wrote a valid handle into `handle`.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn verify_plain_directory(handle: &OwnedHandle) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let info = file_info(handle)?;
    if is_name_surrogate_handle(handle, info.dwFileAttributes)? {
        return Err(permission_denied("refusing to follow reparse point"));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(permission_denied("not a directory"));
    }
    Ok(info)
}

fn verify_modifiable_regular(handle: &OwnedHandle, guard: &Guard) -> io::Result<()> {
    let info = file_info(handle)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
        || is_name_surrogate_handle(handle, info.dwFileAttributes)?
        || info.nNumberOfLinks != 1
    {
        return Err(permission_denied(
            "refusing to modify non-regular, linked, or reparse-point file",
        ));
    }
    let owner = handle_owner_sid(handle)?;
    if !is_allowed_file_owner(
        owner.as_deref(),
        guard.expected_owner(),
        guard.root_owner(),
        guard.process_user(),
        guard.process_default_owner(),
    ) {
        return Err(permission_denied("refusing to modify foreign-owned file"));
    }
    Ok(())
}

fn rename_in_dir(handle: HANDLE, dir: &OwnedHandle, target: &OsStr) -> io::Result<()> {
    let wide = single_component_wide(target)?;
    let name_bytes = wide.len().saturating_mul(size_of::<u16>());
    let name_len =
        u32::try_from(name_bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let name_offset = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let total_bytes = name_offset
        .checked_add(name_bytes)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?
        .max(size_of::<FILE_RENAME_INFORMATION>());
    let total_len =
        u32::try_from(total_bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let words = total_bytes.div_ceil(size_of::<u64>());
    let mut buf = vec![0u64; words];

    let invoke = |buf: &mut [u64], info_class: i32, flags: FILE_RENAME_INFORMATION_0| -> i32 {
        // SAFETY: `buf` is 8-byte aligned and sized for `FILE_RENAME_INFORMATION` + `wide`.
        unsafe {
            let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
            (*info).Anonymous = flags;
            (*info).RootDirectory = dir.as_raw_handle();
            (*info).FileNameLength = name_len;
            let dst = buf.as_mut_ptr().cast::<u8>().add(name_offset).cast::<u16>();
            std::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
            let mut io_status = IO_STATUS_BLOCK {
                Anonymous: IO_STATUS_BLOCK_0 { Status: 0 },
                Information: 0,
            };
            NtSetInformationFile(
                handle,
                &mut io_status,
                buf.as_ptr().cast(),
                total_len,
                info_class,
            )
        }
    };

    let status = invoke(
        &mut buf,
        FileRenameInformationEx,
        FILE_RENAME_INFORMATION_0 {
            Flags: FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS,
        },
    );
    let status = if status == STATUS_INVALID_PARAMETER || status == STATUS_NOT_SUPPORTED {
        invoke(
            &mut buf,
            FileRenameInformation,
            FILE_RENAME_INFORMATION_0 { Flags: 1 },
        )
    } else {
        status
    };
    if status < 0 {
        return Err(nt_error(status));
    }
    Ok(())
}

fn set_disposition_ex(handle: HANDLE, flags: u32) -> io::Result<()> {
    let info_ex = FILE_DISPOSITION_INFO_EX { Flags: flags };
    // SAFETY: `handle` is open with `DELETE` access and `info_ex` matches `FileDispositionInfoEx`.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfoEx,
            (&info_ex as *const FILE_DISPOSITION_INFO_EX).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn is_disposition_unsupported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error().map(|code| code as u32),
        Some(ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED | ERROR_INVALID_FUNCTION)
    )
}

fn delete_handle(handle: HANDLE) -> io::Result<()> {
    let posix = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS;
    let err = match set_disposition_ex(
        handle,
        posix | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    ) {
        Ok(()) => return Ok(()),
        Err(err) if is_disposition_unsupported(&err) => match set_disposition_ex(handle, posix) {
            Ok(()) => return Ok(()),
            Err(err) => err,
        },
        Err(err) => return Err(err),
    };
    if !is_disposition_unsupported(&err) {
        return Err(err);
    }
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `handle` is open with `DELETE` access and `info` matches `FileDispositionInfo`.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            (&info as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Walks each component relative to its open parent directory handle with
/// `FILE_OPEN_REPARSE_POINT`, so swapping a directory for a junction or symlink cannot redirect it.
fn open_dir(
    base: &Path,
    names: &[OsString],
    create: bool,
    writable: bool,
    guard: &Guard,
) -> io::Result<OwnedHandle> {
    if guard.detect_failed() {
        return Err(permission_denied(
            "failed to query Windows process identity",
        ));
    }
    let mut access = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    if writable {
        access |= FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY;
    }
    let mut dir = open_root_no_reparse(base, access)?;
    let root_info = verify_plain_directory(&dir)?;
    if let Some(expected) = guard.root_id()
        && RootIdentity::from_info(&root_info) != expected
    {
        return Err(permission_denied("home directory identity changed"));
    }
    for name in names {
        let next = match nt_create_relative(&dir, name, access, FILE_OPEN, FILE_DIRECTORY_FILE) {
            Ok(next) => next,
            Err(err) if err.kind() == io::ErrorKind::NotFound && create => {
                match nt_create_relative(&dir, name, access, FILE_CREATE, FILE_DIRECTORY_FILE) {
                    Ok(created) => created,
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                        nt_create_relative(&dir, name, access, FILE_OPEN, FILE_DIRECTORY_FILE)?
                    }
                    Err(err) => return Err(err),
                }
            }
            Err(err) => return Err(err),
        };
        verify_plain_directory(&next)?;
        dir = next;
    }
    Ok(dir)
}

pub(super) fn create_dir_all(base: &Path, names: &[OsString], guard: &Guard) -> io::Result<()> {
    open_dir(base, names, true, true, guard)?;
    Ok(())
}

pub(super) fn sync_dir_path(base: &Path, names: &[OsString], guard: &Guard) -> io::Result<()> {
    open_dir(base, names, false, false, guard)?;
    Ok(())
}

pub(super) fn create_new_file(base: &Path, names: &[OsString], guard: &Guard) -> io::Result<File> {
    let (parents, name) = split_name(names)?;
    let dir = open_dir(base, parents, true, true, guard)?;
    let handle = nt_create_relative(
        &dir,
        name,
        FILE_GENERIC_WRITE | DELETE | SYNCHRONIZE,
        FILE_CREATE,
        FILE_NON_DIRECTORY_FILE,
    )?;
    Ok(File::from(handle))
}

pub(super) fn rename_file(
    from_base: &Path,
    from_names: &[OsString],
    to_base: &Path,
    to_names: &[OsString],
    guard: &Guard,
) -> io::Result<()> {
    let (from_parents, from_name) = split_name(from_names)?;
    let (to_parents, to_name) = split_name(to_names)?;
    let from_dir = open_dir(from_base, from_parents, false, false, guard)?;
    let to_dir = open_dir(to_base, to_parents, true, true, guard)?;
    let handle = nt_create_relative(
        &from_dir,
        from_name,
        DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE,
    )?;
    verify_modifiable_regular(&handle, guard)?;
    rename_in_dir(handle.as_raw_handle(), &to_dir, to_name)
}

pub(super) fn write_file(
    base: &Path,
    names: &[OsString],
    temp: &OsStr,
    guard: &Guard,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let (parents, name) = split_name(names)?;
    let dir = open_dir(base, parents, true, true, guard)?;
    let handle = nt_create_relative(
        &dir,
        temp,
        FILE_GENERIC_WRITE | DELETE | SYNCHRONIZE,
        FILE_CREATE,
        FILE_NON_DIRECTORY_FILE,
    )?;
    let mut file = File::from(handle);
    let written = (|| {
        fill(&mut file)?;
        file.sync_all()?;
        rename_in_dir(file.as_raw_handle(), &dir, name)
    })();
    if written.is_err() {
        let _ = delete_handle(file.as_raw_handle());
    }
    written
}

pub(super) fn append_file(
    base: &Path,
    names: &[OsString],
    guard: &Guard,
    bytes: &[u8],
) -> io::Result<()> {
    let (parents, name) = split_name(names)?;
    let dir = open_dir(base, parents, false, false, guard)?;
    let access = (FILE_GENERIC_WRITE & !FILE_WRITE_DATA) | FILE_READ_ATTRIBUTES | READ_CONTROL;
    let handle = nt_create_relative(&dir, name, access, FILE_OPEN, FILE_NON_DIRECTORY_FILE)?;
    verify_modifiable_regular(&handle, guard)?;
    let mut file = File::from(handle);
    file.write_all(bytes)?;
    file.sync_data()
}

pub(super) fn truncate_file(
    base: &Path,
    names: &[OsString],
    guard: &Guard,
    len: u64,
) -> io::Result<()> {
    let (parents, name) = split_name(names)?;
    let dir = open_dir(base, parents, false, false, guard)?;
    let access = FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | READ_CONTROL;
    let handle = nt_create_relative(&dir, name, access, FILE_OPEN, FILE_NON_DIRECTORY_FILE)?;
    verify_modifiable_regular(&handle, guard)?;
    let file = File::from(handle);
    file.set_len(len)?;
    file.sync_data()
}

pub(super) fn open_read(base: &Path, names: &[OsString], guard: &Guard) -> io::Result<File> {
    let (parents, name) = split_name(names)?;
    let dir = open_dir(base, parents, false, false, guard)?;
    let access = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    let handle = nt_create_relative(&dir, name, access, FILE_OPEN, FILE_NON_DIRECTORY_FILE)?;
    let info = file_info(&handle)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
        || is_name_surrogate_handle(&handle, info.dwFileAttributes)?
        || info.nNumberOfLinks != 1
    {
        return Err(permission_denied("not a regular single-link file"));
    }
    Ok(File::from(handle))
}

pub(super) fn read_file(base: &Path, names: &[OsString], guard: &Guard) -> io::Result<Vec<u8>> {
    let mut file = open_read(base, names, guard)?;
    let size = file.metadata().map_or(0, |meta| meta.len());
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub(super) fn open_read_entry(
    base: &Path,
    names: &[OsString],
    guard: &Guard,
) -> io::Result<super::HomeEntry> {
    let handle = if names.is_empty() {
        open_dir(base, &[], false, false, guard)?
    } else {
        let (parents, name) = split_name(names)?;
        let dir = open_dir(base, parents, false, false, guard)?;
        let access = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        nt_create_relative(&dir, name, access, FILE_OPEN, 0)?
    };
    let info = file_info(&handle)?;
    if is_name_surrogate_handle(&handle, info.dwFileAttributes)? {
        return Err(permission_denied("refusing to follow reparse point"));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        let file = File::from(handle);
        let meta = file.metadata()?;
        return Ok(super::HomeEntry::Dir(super::HomeReadDir {
            meta,
            inner: super::HomeReadDirInner::Windows(file),
        }));
    }
    if info.nNumberOfLinks != 1 {
        return Err(permission_denied("not a regular single-link file"));
    }
    let file = File::from(handle);
    let meta = file.metadata()?;
    Ok(super::HomeEntry::File { file, meta })
}

pub(super) fn remove_file(base: &Path, names: &[OsString], guard: &Guard) -> io::Result<()> {
    let (parents, name) = split_name(names)?;
    let dir = open_dir(base, parents, false, false, guard)?;
    let access = DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    let handle = nt_create_relative(&dir, name, access, FILE_OPEN, FILE_NON_DIRECTORY_FILE)?;
    delete_handle(handle.as_raw_handle())
}

pub(super) fn touch_file(base: &Path, names: &[OsString], guard: &Guard) -> io::Result<()> {
    let (parents, name) = split_name(names)?;
    let dir = open_dir(base, parents, false, false, guard)?;
    let access = FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
    let handle = nt_create_relative(&dir, name, access, FILE_OPEN, FILE_NON_DIRECTORY_FILE)?;
    verify_modifiable_regular(&handle, guard)?;
    File::from(handle).set_modified(std::time::SystemTime::now())
}

pub(super) fn create_temp_file(
    base: &Path,
    names: &[OsString],
    temp: &OsStr,
    guard: &Guard,
) -> io::Result<File> {
    let dir = open_dir(base, names, true, true, guard)?;
    let access = FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE | SYNCHRONIZE;
    let handle = nt_create_relative(
        &dir,
        temp,
        access,
        FILE_CREATE,
        FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE,
    )?;
    Ok(File::from(handle))
}

pub(super) fn create_unprivileged_temp_file(dir: &Path, temp: &OsStr) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;

    std::fs::create_dir_all(dir)?;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(dir.join(temp))
}

impl Guard {
    pub(super) fn detect() -> Option<Self> {
        let id = match query_process_identity() {
            Ok(id) => id,
            Err(_) => {
                return Some(Self {
                    process_user: String::new(),
                    process_default_owner: String::new(),
                    owner_sid: OwnerSidConfig::DetectFailed,
                    root_owner: None,
                    root_id: None,
                });
            }
        };
        if !id.is_service && !id.token_elevated {
            return None;
        }
        let owner_sid = match std::env::var(OWNER_SID_ENV) {
            Ok(raw) => match parse_owner_sid(&raw) {
                Some(parsed) => OwnerSidConfig::Valid(parsed),
                None => OwnerSidConfig::Invalid,
            },
            Err(_) => OwnerSidConfig::Unset,
        };
        Some(Self {
            process_user: id.user_sid,
            process_default_owner: id.default_owner_sid,
            owner_sid,
            root_owner: None,
            root_id: None,
        })
    }

    pub(super) fn for_testing(owner_sid: Option<&str>) -> io::Result<Self> {
        let id = query_process_identity()?;
        let owner_sid = match owner_sid {
            Some(raw) => match parse_owner_sid(raw) {
                Some(parsed) => OwnerSidConfig::Valid(parsed),
                None => return Err(permission_denied("invalid Windows owner SID")),
            },
            None => OwnerSidConfig::Unset,
        };
        Ok(Self {
            process_user: id.user_sid,
            process_default_owner: id.default_owner_sid,
            owner_sid,
            root_owner: None,
            root_id: None,
        })
    }

    pub(super) fn current_process_sid() -> io::Result<String> {
        Ok(query_process_identity()?.user_sid)
    }

    pub(super) fn validate_root(&mut self, root: &Path) -> io::Result<()> {
        if self.detect_failed() {
            return Err(permission_denied(
                "failed to query Windows process identity",
            ));
        }
        let handle = open_root_no_reparse(root, FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE)?;
        let info = verify_plain_directory(&handle)?;
        let (root_owner, aces) = handle_security(&handle)?;
        match &self.owner_sid {
            OwnerSidConfig::DetectFailed => {
                return Err(permission_denied(
                    "failed to query Windows process identity",
                ));
            }
            OwnerSidConfig::Invalid => {
                return Err(permission_denied("invalid CONCORD_HOME_OWNER_SID"));
            }
            OwnerSidConfig::Valid(expected) => {
                if !is_valid_root_security(expected, root_owner.as_deref(), aces.as_deref()) {
                    return Err(permission_denied(
                        "home directory is not owned by the invoking user",
                    ));
                }
            }
            OwnerSidConfig::Unset => {}
        }
        self.root_owner = root_owner;
        self.root_id = Some(RootIdentity::from_info(&info));
        Ok(())
    }

    fn detect_failed(&self) -> bool {
        matches!(self.owner_sid, OwnerSidConfig::DetectFailed)
    }

    fn process_user(&self) -> &str {
        &self.process_user
    }

    fn process_default_owner(&self) -> &str {
        &self.process_default_owner
    }

    fn expected_owner(&self) -> Option<&str> {
        match &self.owner_sid {
            OwnerSidConfig::Valid(sid) => Some(sid.as_str()),
            _ => None,
        }
    }

    fn root_owner(&self) -> Option<&str> {
        self.root_owner.as_deref()
    }

    fn root_id(&self) -> Option<RootIdentity> {
        self.root_id
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    fn names(parts: &[&str]) -> Vec<OsString> {
        parts.iter().map(OsString::from).collect()
    }

    fn make_junction(link: &Path, target: &Path) {
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .status()
            .expect("spawn mklink /J");
        assert!(status.success(), "mklink /J failed: {status}");
    }

    #[test]
    fn direct_toctou_junction_is_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("victim");
        std::fs::write(&victim, "precious").unwrap();
        make_junction(&dir.path().join("profiles"), outside.path());

        let guard = Guard::for_testing(None).unwrap();
        let temp = OsString::from(".t.tmp");
        assert_eq!(
            write_file(
                dir.path(),
                &names(&["profiles", "x"]),
                &temp,
                &guard,
                |file| file.write_all(b"evil")
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            append_file(dir.path(), &names(&["profiles", "victim"]), &guard, b"evil")
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            truncate_file(dir.path(), &names(&["profiles", "victim"]), &guard, 0)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            read_file(dir.path(), &names(&["profiles", "victim"]), &guard)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious");
        assert!(!outside.path().join("x").exists());
    }

    #[test]
    fn direct_toctou_planted_final_symlink_is_replaced_without_touching_target() {
        const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "precious").unwrap();
        let target = dir.path().join("config.yaml");
        if let Err(err) = std::os::windows::fs::symlink_file(&victim, &target) {
            if err.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) {
                eprintln!(
                    "skipping direct_toctou_planted_final_symlink_is_replaced_without_touching_target: \
                     symlink_file returned ERROR_PRIVILEGE_NOT_HELD (1314); run as SYSTEM/Admin or enable Developer Mode"
                );
                return;
            }
            panic!("symlink_file failed unexpectedly: {err}");
        }

        let guard = Guard::for_testing(None).unwrap();
        assert_eq!(
            append_file(dir.path(), &names(&["config.yaml"]), &guard, b"evil")
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            truncate_file(dir.path(), &names(&["config.yaml"]), &guard, 0)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious");

        let temp = OsString::from(".c.tmp");
        write_file(
            dir.path(),
            &names(&["config.yaml"]),
            &temp,
            &guard,
            |file| file.write_all(b"new"),
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious");
        assert!(
            !std::fs::symlink_metadata(&target)
                .unwrap()
                .file_type()
                .is_symlink(),
            "replaced target must be a regular file, not a reparse point"
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new");
    }

    #[test]
    fn direct_toctou_remove_dir_all_never_follows_junction_parent_or_child() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_sub = outside.path().join("3");
        std::fs::create_dir(&outside_sub).unwrap();
        let victim = outside_sub.join("precious.txt");
        std::fs::write(&victim, "keep").unwrap();

        let profiles = dir.path().join("profiles");
        std::fs::create_dir(&profiles).unwrap();
        make_junction(&profiles.join("providers"), outside.path());

        let mut guard = Guard::for_testing(None).unwrap();
        guard.validate_root(dir.path()).unwrap();

        let err = remove_dir_all(dir.path(), &names(&["profiles", "providers", "3"]), &guard)
            .expect_err("remove_dir_all through junction parent must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");

        let real_tree = dir.path().join("cleanme");
        std::fs::create_dir_all(real_tree.join("nested")).unwrap();
        std::fs::write(real_tree.join("nested").join("a.txt"), "gone").unwrap();
        make_junction(&real_tree.join("escape-junc"), outside.path());

        remove_dir_all(dir.path(), &names(&["cleanme"]), &guard).unwrap();
        assert!(!real_tree.exists());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
    }
}
