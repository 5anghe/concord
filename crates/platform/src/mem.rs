#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_vm_rss(status: &str) -> Option<u64> {
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?;
    let kib: u64 = line.split_whitespace().next()?.parse().ok()?;
    Some(kib * 1024)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn resident_memory() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| parse_vm_rss(&status))
        .unwrap_or(0)
}

#[cfg(target_os = "macos")]
pub fn resident_memory() -> u64 {
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: all-zero is a valid `proc_taskinfo`, and the kernel fills at most `size` bytes.
    unsafe {
        let mut info: libc::proc_taskinfo = std::mem::zeroed();
        let pid = std::process::id() as libc::c_int;
        let out = std::ptr::from_mut(&mut info).cast();
        let written = libc::proc_pidinfo(pid, libc::PROC_PIDTASKINFO, 0, out, size);
        if written == size {
            info.pti_resident_size
        } else {
            0
        }
    }
}

#[cfg(windows)]
pub fn resident_memory() -> u64 {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // SAFETY: all-zero is a valid counters struct and `cb` carries its real size.
    unsafe {
        let mut counters: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let ok = K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb);
        if ok != 0 {
            counters.WorkingSetSize as u64
        } else {
            0
        }
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
)))]
pub fn resident_memory() -> u64 {
    0
}

#[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "musl"))]
fn purge_jemalloc() -> libc::c_int {
    // Flush the calling thread's tcache if the user enabled tcache via `_RJEM_MALLOC_CONF`.
    // Returns `EFAULT` when `tcache:false`, which is harmless.
    // SAFETY: `thread.tcache.flush` is NUL-terminated and neither reads nor writes buffers.
    unsafe {
        let _ = tikv_jemalloc_sys::mallctl(
            c"thread.tcache.flush".as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        );
    }
    // `4096` is `MALLCTL_ARENAS_ALL` (`jemalloc_macros.h.in`), purging all arenas.
    // SAFETY: `arena.4096.purge` is NUL-terminated and neither reads nor writes buffers.
    unsafe {
        tikv_jemalloc_sys::mallctl(
            c"arena.4096.purge".as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        )
    }
}

pub fn release_free_memory() {
    #[cfg(target_vendor = "apple")]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(
                zone: *mut libc::c_void,
                goal: libc::size_t,
            ) -> libc::size_t;
        }
        // SAFETY: a null zone stands for all of them, and a goal of 0 for all they can return.
        unsafe {
            malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: `malloc_trim` takes no pointers.
    unsafe {
        libc::malloc_trim(0);
    }
    #[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "musl"))]
    {
        let _ = purge_jemalloc();
    }
    #[cfg(target_os = "android")]
    {
        // The libc stub of API 24 and 25 has no `mallopt`, and a direct reference would fail to load there.
        type Mallopt = unsafe extern "C" fn(libc::c_int, libc::c_int) -> libc::c_int;
        const M_PURGE: libc::c_int = -101;
        // SAFETY: `dlsym` is given a NUL-terminated name; `mallopt` takes plain integers.
        unsafe {
            let symbol = libc::dlsym(libc::RTLD_DEFAULT, c"mallopt".as_ptr());
            if !symbol.is_null() {
                std::mem::transmute::<*mut libc::c_void, Mallopt>(symbol)(M_PURGE, 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rss_is_read_from_the_status_file() {
        let status = "Name:\tcore\nVmPeak:\t 200 kB\nVmRSS:\t   1234 kB\nThreads:\t4\n";
        assert_eq!(parse_vm_rss(status), Some(1234 * 1024));
        assert_eq!(parse_vm_rss("Name:\tcore\n"), None);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn the_running_test_has_resident_memory() {
        assert!(resident_memory() > 1024 * 1024);
        release_free_memory();
    }

    #[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "musl"))]
    #[test]
    fn release_free_memory_purges_jemalloc_dirty_pages() {
        fn read_rss_anon() -> u64 {
            let status =
                std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
            let line = status
                .lines()
                .find_map(|line| line.strip_prefix("RssAnon:"))
                .expect("RssAnon line present");
            let kib: u64 = line
                .split_whitespace()
                .next()
                .expect("RssAnon value")
                .parse()
                .expect("RssAnon integer");
            kib * 1024
        }

        fn set_dirty_decay(ms: libc::ssize_t) -> libc::ssize_t {
            let mut arena: libc::c_uint = 0;
            let mut arena_len = std::mem::size_of::<libc::c_uint>();
            // SAFETY: `arena` is a valid `c_uint` matching `arena_len`.
            let rc_arena = unsafe {
                tikv_jemalloc_sys::mallctl(
                    c"thread.arena".as_ptr(),
                    std::ptr::from_mut(&mut arena).cast(),
                    &raw mut arena_len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            assert_eq!(rc_arena, 0, "thread.arena mallctl failed");
            let mut prev: libc::ssize_t = 0;
            let mut prev_len = std::mem::size_of::<libc::ssize_t>();
            let mut next = ms;
            let key = std::ffi::CString::new(format!("arena.{arena}.dirty_decay_ms"))
                .expect("valid mallctl name");
            // SAFETY: both pointers refer to valid `ssize_t` values matching the passed lengths.
            let rc_arena_decay = unsafe {
                tikv_jemalloc_sys::mallctl(
                    key.as_ptr(),
                    std::ptr::from_mut(&mut prev).cast(),
                    &raw mut prev_len,
                    std::ptr::from_mut(&mut next).cast(),
                    std::mem::size_of::<libc::ssize_t>(),
                )
            };
            assert_eq!(
                rc_arena_decay, 0,
                "arena.{arena}.dirty_decay_ms mallctl failed"
            );
            prev
        }

        struct DecayGuard(libc::ssize_t);
        impl Drop for DecayGuard {
            fn drop(&mut self) {
                let _ = set_dirty_decay(self.0);
            }
        }

        let _guard = DecayGuard(set_dirty_decay(60_000));
        assert_eq!(purge_jemalloc(), 0);
        let baseline = read_rss_anon();

        // Allocate 32 x 512 KiB (16 MiB), below jemalloc's 8 MiB oversize_threshold and above
        // 32 KiB tcache_max, so freed pages land directly in arena dirty extents.
        const BLOCKS: usize = 32;
        const BLOCK_SIZE: usize = 512 * 1024;
        let mut ptrs = Vec::with_capacity(BLOCKS);
        for _ in 0..BLOCKS {
            // SAFETY: non-zero allocation size; result is checked for null before use.
            let ptr = unsafe { tikv_jemalloc_sys::malloc(BLOCK_SIZE) }.cast::<u8>();
            assert!(!ptr.is_null(), "jemalloc allocation failed");
            for offset in (0..BLOCK_SIZE).step_by(4096) {
                // SAFETY: `offset < BLOCK_SIZE` lies within the allocated block.
                unsafe {
                    ptr.add(offset).write_volatile(0xA5);
                }
            }
            ptrs.push(ptr);
        }
        for ptr in ptrs {
            // SAFETY: each pointer came from `tikv_jemalloc_sys::malloc` and is freed once.
            unsafe {
                tikv_jemalloc_sys::free(ptr.cast());
            }
        }

        let after_free = read_rss_anon();
        assert!(
            after_free >= baseline + 12 * 1024 * 1024,
            "expected jemalloc dirty pages to stay resident before purge: baseline={baseline} after_free={after_free}"
        );

        release_free_memory();
        let after_purge = read_rss_anon();
        assert!(
            after_free.saturating_sub(after_purge) >= 8 * 1024 * 1024,
            "expected release_free_memory() to purge jemalloc dirty pages: after_free={after_free} after_purge={after_purge}"
        );
    }
}
