use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_SUCCESS, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetTokenInformation,
    INHERIT_ONLY_ACE, IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
    WinCreatorOwnerRightsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub const HOW_TO_FIX: &str = "icacls <file> /inheritance:r /grant:r \"%USERNAME%:F\"";

/// Full access for the owner, the system and the administrators, and nothing from the parent folder.
const PRIVATE_FILE: &str = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)";
/// The same, also for everything that is created inside later.
const PRIVATE_DIRECTORY: &str = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Kinds of entries in an access list. The names are missing in the parts of windows-sys used here.
const ACCESS_ALLOWED: u8 = 0;
const ACCESS_DENIED: u8 = 1;

/// Room for a `TOKEN_USER` and the longest account identifier (68 bytes) behind it.
const TOKEN_USER_WORDS: usize = 16;

/// Creates a new file for writing. An existing one is never touched.
pub fn create_file(path: &Path) -> io::Result<File> {
    let path = wide(path)?;
    let access = SecurityDescriptor::parse(PRIVATE_FILE)?;
    // SAFETY: the path ends with a zero, and `access` outlives the call.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_WRITE,
            0,
            &access.attributes(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle was just opened and belongs to nobody else.
    Ok(unsafe { File::from_raw_handle(handle) })
}

pub fn create_directory(path: &Path) -> io::Result<()> {
    let path = wide(path)?;
    let access = SecurityDescriptor::parse(PRIVATE_DIRECTORY)?;
    // SAFETY: the path ends with a zero, and `access` outlives the call.
    check(unsafe { CreateDirectoryW(path.as_ptr(), &access.attributes()) })
}

/// Whether an account besides the owner, this user, the system and the administrators has access.
pub fn is_open_to_others(file: &File) -> io::Result<bool> {
    let (mut owner, mut list, mut descriptor): (PSID, *mut ACL, PSECURITY_DESCRIPTOR) =
        (null_mut(), null_mut(), null_mut());
    // SAFETY: the file is open and all results outlive the call.
    let result = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut list,
            null_mut(),
            &mut descriptor,
        )
    };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    // `owner` and `list` point into the descriptor, so it is kept until the end.
    let _descriptor = SecurityDescriptor(descriptor);
    if list.is_null() {
        // Without a list everybody has access. That is also the answer of disks that store no owners.
        return Ok(true);
    }
    let user = CurrentUser::read()?;
    // SAFETY: the list is valid as long as the descriptor.
    let count = u32::from(unsafe { (*list).AceCount });
    for index in 0..count {
        if grants_access_to_others(list, index, &[owner, user.id()])? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn grants_access_to_others(list: *const ACL, index: u32, trusted: &[PSID]) -> io::Result<bool> {
    let mut entry: *mut c_void = null_mut();
    // SAFETY: the caller keeps the list alive, and `GetAce` checks the index.
    check(unsafe { GetAce(list, index, &mut entry) })?;
    // SAFETY: every entry starts with this header.
    let header = unsafe { *entry.cast::<ACE_HEADER>() };
    if header.AceType == ACCESS_DENIED || u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
        return Ok(false);
    }
    if header.AceType != ACCESS_ALLOWED {
        // Rare conditional entries are not understood here, so they count as open.
        return Ok(true);
    }
    // SAFETY: an entry of this kind has this layout, and the account starts at `SidStart`.
    let account: PSID = unsafe { (&raw mut (*entry.cast::<ACCESS_ALLOWED_ACE>()).SidStart).cast() };
    let always_allowed = [WinLocalSystemSid, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid];
    // SAFETY: all identifiers are valid, they come from the system and are still in memory.
    let is_expected = unsafe {
        always_allowed.iter().any(|kind| IsWellKnownSid(account, *kind) != 0)
            || trusted.iter().any(|known| EqualSid(account, *known) != 0)
    };
    Ok(!is_expected)
}

/// A descriptor that the system allocated.
struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    fn parse(text: &str) -> io::Result<Self> {
        let text: Vec<u16> = text.encode_utf16().chain([0]).collect();
        let mut descriptor = null_mut();
        // SAFETY: the text ends with a zero, and null means that the size is not wanted.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        })?;
        Ok(Self(descriptor))
    }

    /// Valid as long as `self`.
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: the system allocated it for this program, and nothing uses it any more.
        unsafe { LocalFree(self.0) };
    }
}

/// The account that runs this program. The system writes a pointer into the answer itself, so the
/// answer stays at one place on the heap.
struct CurrentUser(Box<[u64; TOKEN_USER_WORDS]>);

impl CurrentUser {
    fn read() -> io::Result<Self> {
        let mut token: HANDLE = null_mut();
        // SAFETY: the handle of the own process is always valid, and `token` outlives the call.
        check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
        let mut answer = Box::new([0_u64; TOKEN_USER_WORDS]);
        let mut length = 0;
        // SAFETY: the size given is the size of `answer`, which is aligned for a `TOKEN_USER`.
        let result = check(unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                answer.as_mut_ptr().cast(),
                size_of_val(&*answer) as u32,
                &mut length,
            )
        });
        // SAFETY: the token was opened above and is not used again.
        unsafe { CloseHandle(token) };
        result.map(|()| Self(answer))
    }

    /// Valid as long as `self`.
    fn id(&self) -> PSID {
        // SAFETY: `read` filled the buffer with a `TOKEN_USER`.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }
}

fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let text: Vec<u16> = path.as_os_str().encode_wide().collect();
    if text.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "the path contains a zero character"));
    }
    Ok(text.into_iter().chain([0]).collect())
}

fn check(result: i32) -> io::Result<()> {
    if result == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}
