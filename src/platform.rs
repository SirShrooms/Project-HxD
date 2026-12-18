//! Windows-only data sources: whole disks and other programs' memory.
//! On other systems these functions return "not supported".
//!
//! Disks need the app to run as administrator. Process memory needs the same
//! rights as the target program (run as administrator for system processes).

use std::io;

use crate::document::RawSource;

pub struct DiskInfo {
    pub path: String,      // e.g. \\.\PhysicalDrive0 or \\.\C:
    pub label: String,     // e.g. "Disk 0" or "Drive C:"
    pub size: Option<u64>, // None when it couldn't be opened (usually: not admin)
}

pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
}

pub struct Region {
    pub base: u64,
    pub size: u64,
    pub protect: &'static str, // "R", "RW", "RX", "RWX", ...
    pub kind: &'static str,    // "Image" (a loaded exe/dll), "Mapped" or "Private"
    pub module: String,        // file name for Image/Mapped regions
    pub writable: bool,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom};
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
    use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{GET_LENGTH_INFORMATION, IOCTL_DISK_GET_LENGTH_INFO};
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE,
        PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
        PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, VirtualQueryEx,
    };
    use windows_sys::Win32::System::ProcessStatus::GetMappedFileNameW;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
        PROCESS_VM_WRITE,
    };

    fn valid(h: HANDLE) -> bool {
        !h.is_null() && h != INVALID_HANDLE_VALUE
    }

    // ---- Disks ----

    struct DiskSource(File);

    impl RawSource for DiskSource {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            // Our reads are whole 64 KiB pages, which keeps them sector-aligned
            // as raw disk reads require.
            self.0.seek(SeekFrom::Start(offset))?;
            self.0.read_exact(buf)
        }
        fn write_at(&mut self, _: u64, _: &[u8]) -> io::Result<()> {
            Err(io::Error::other("disks are opened read-only"))
        }
    }

    fn disk_length(file: &File) -> io::Result<u64> {
        let mut info = GET_LENGTH_INFORMATION { Length: 0 };
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle() as HANDLE,
                IOCTL_DISK_GET_LENGTH_INFO,
                std::ptr::null(),
                0,
                &mut info as *mut _ as *mut c_void,
                size_of::<GET_LENGTH_INFORMATION>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(info.Length as u64)
    }

    fn open_device(path: &str) -> io::Result<(File, u64)> {
        let file = OpenOptions::new().read(true).open(path)?;
        let len = disk_length(&file)?;
        Ok((file, len))
    }

    pub fn list_disks() -> Vec<DiskInfo> {
        let mut disks = Vec::new();
        for n in 0..16 {
            let path = format!(r"\\.\PhysicalDrive{n}");
            match open_device(&path) {
                Ok((_, len)) => disks.push(DiskInfo {
                    path,
                    label: format!("Disk {n}"),
                    size: Some(len),
                }),
                // Access denied means it exists but we need admin rights.
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => disks.push(DiskInfo {
                    path,
                    label: format!("Disk {n}"),
                    size: None,
                }),
                Err(_) => {}
            }
        }
        let mask = unsafe { GetLogicalDrives() };
        for i in 0..26u32 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let letter = (b'A' + i as u8) as char;
            let path = format!(r"\\.\{letter}:");
            let size = open_device(&path).ok().map(|(_, len)| len);
            disks.push(DiskInfo {
                path,
                label: format!("Drive {letter}:"),
                size,
            });
        }
        disks
    }

    pub fn open_disk(path: &str) -> io::Result<(Box<dyn RawSource>, u64)> {
        let (file, len) = open_device(path)?;
        Ok((Box::new(DiskSource(file)), len))
    }

    // ---- Processes ----

    pub fn list_processes() -> Vec<ProcessInfo> {
        let mut list = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if !valid(snap) {
                return list;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            let mut ok = Process32FirstW(snap, &mut entry);
            while ok != 0 {
                let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(260);
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                if entry.th32ProcessID != 0 {
                    list.push(ProcessInfo {
                        pid: entry.th32ProcessID,
                        name,
                    });
                }
                ok = Process32NextW(snap, &mut entry);
            }
            CloseHandle(snap);
        }
        list.sort_by_key(|p| p.name.to_lowercase());
        list
    }

    /// An open process handle, closed automatically when dropped.
    struct Process(HANDLE);

    impl Drop for Process {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Open with write access if allowed, otherwise read-only.
    /// Returns the handle and whether writing is possible.
    fn open_process(pid: u32) -> io::Result<(Process, bool)> {
        unsafe {
            let rw = PROCESS_VM_READ
                | PROCESS_VM_WRITE
                | PROCESS_VM_OPERATION
                | PROCESS_QUERY_INFORMATION;
            let h = OpenProcess(rw, 0, pid);
            if valid(h) {
                return Ok((Process(h), true));
            }
            let h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid);
            if valid(h) {
                return Ok((Process(h), false));
            }
            Err(io::Error::last_os_error())
        }
    }

    fn protect_name(p: u32) -> (&'static str, bool) {
        match p & 0xFF {
            PAGE_READONLY => ("R", false),
            PAGE_READWRITE => ("RW", true),
            PAGE_WRITECOPY => ("RW (copy)", true),
            PAGE_EXECUTE => ("X", false),
            PAGE_EXECUTE_READ => ("RX", false),
            PAGE_EXECUTE_READWRITE => ("RWX", true),
            PAGE_EXECUTE_WRITECOPY => ("RWX (copy)", true),
            _ => ("?", false),
        }
    }

    pub fn list_regions(pid: u32) -> io::Result<Vec<Region>> {
        let (process, _) = open_process(pid)?;
        let mut regions = Vec::new();
        let mut addr: u64 = 0;
        unsafe {
            loop {
                let mut info: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
                let got = VirtualQueryEx(
                    process.0,
                    addr as *const c_void,
                    &mut info,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                );
                if got == 0 {
                    break;
                }
                let base = info.BaseAddress as u64;
                let size = info.RegionSize as u64;
                let readable = info.State == MEM_COMMIT
                    && info.Protect & PAGE_NOACCESS == 0
                    && info.Protect & PAGE_GUARD == 0
                    && info.Protect != 0;
                if readable {
                    let kind = match info.Type {
                        MEM_IMAGE => "Image",
                        MEM_MAPPED => "Mapped",
                        _ => "Private",
                    };
                    let module = if kind == "Private" {
                        String::new()
                    } else {
                        let mut name = [0u16; 512];
                        let n = GetMappedFileNameW(
                            process.0,
                            base as *const c_void,
                            name.as_mut_ptr(),
                            512,
                        );
                        let full = String::from_utf16_lossy(&name[..n as usize]);
                        full.rsplit('\\').next().unwrap_or("").to_string()
                    };
                    let (protect, writable) = protect_name(info.Protect);
                    regions.push(Region {
                        base,
                        size,
                        protect,
                        kind,
                        module,
                        writable,
                    });
                }
                let next = base.saturating_add(size);
                if next <= addr {
                    break;
                }
                addr = next;
            }
        }
        Ok(regions)
    }

    struct ProcessSource {
        process: Process,
        base: u64,
    }

    impl RawSource for ProcessSource {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let mut done = 0usize;
            let ok = unsafe {
                ReadProcessMemory(
                    self.process.0,
                    (self.base + offset) as *const c_void,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    &mut done,
                )
            };
            if ok == 0 || done != buf.len() {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            let mut done = 0usize;
            let ok = unsafe {
                WriteProcessMemory(
                    self.process.0,
                    (self.base + offset) as *const c_void,
                    data.as_ptr() as *const c_void,
                    data.len(),
                    &mut done,
                )
            };
            if ok == 0 || done != data.len() {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    /// Open `size` bytes of a process's memory starting at address `base`.
    /// Returns the source and whether it can be written to.
    pub fn open_region(
        pid: u32,
        base: u64,
        size: u64,
        region_writable: bool,
    ) -> io::Result<(Box<dyn RawSource>, bool)> {
        let (process, can_write) = open_process(pid)?;
        // Check it can actually be read before handing it over.
        let mut probe = [0u8; 1];
        let mut src = ProcessSource { process, base };
        src.read_at(0, &mut probe)?;
        let _ = size;
        Ok((Box::new(src), can_write && region_writable))
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    fn unsupported() -> io::Error {
        io::Error::other("only available on Windows")
    }

    pub fn list_disks() -> Vec<DiskInfo> {
        Vec::new()
    }
    pub fn open_disk(_: &str) -> io::Result<(Box<dyn RawSource>, u64)> {
        Err(unsupported())
    }
    pub fn list_processes() -> Vec<ProcessInfo> {
        Vec::new()
    }
    pub fn list_regions(_: u32) -> io::Result<Vec<Region>> {
        Err(unsupported())
    }
    pub fn open_region(_: u32, _: u64, _: u64, _: bool) -> io::Result<(Box<dyn RawSource>, bool)> {
        Err(unsupported())
    }
}

pub use imp::{list_disks, list_processes, list_regions, open_disk, open_region};
