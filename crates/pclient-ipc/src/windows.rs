//! Named pipes for the same-user preview and the LocalSystem service.
//! The service pipe has a SYSTEM owner and a DACL for one explicitly authorized SID.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, OWNER_SECURITY_INFORMATION, PSID, RevertToSelf, SECURITY_ATTRIBUTES,
    TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_WRITE_DATA, OPEN_EXISTING,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, ImpersonateNamedPipeClient};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

const HANDSHAKE: u8 = 1;
pub const SYSTEM_SID: &str = "S-1-5-18";
const CLIENT_ACCESS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA;

#[derive(Debug, thiserror::Error)]
pub enum WindowsTransportError {
    #[error("Windows IPC error: {0}")]
    Io(#[from] io::Error),
    #[error("Windows IPC peer has an unexpected user SID")]
    Unauthorized,
    #[error("invalid local pipe name; use \\\\.\\pipe\\ followed by letters, digits, '-' or '_'")]
    InvalidName,
    #[error("invalid Windows IPC handshake")]
    InvalidHandshake,
    #[error("invalid service client SID")]
    InvalidSid,
}

fn check_name(name: &str) -> Result<(), WindowsTransportError> {
    let suffix = name
        .strip_prefix(r"\\.\pipe\")
        .ok_or(WindowsTransportError::InvalidName)?;
    if suffix.is_empty()
        || suffix.len() > 180
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(WindowsTransportError::InvalidName);
    }
    Ok(())
}

fn last_error() -> WindowsTransportError {
    WindowsTransportError::Io(io::Error::last_os_error())
}

/// Get the SID of the user running this process.
pub fn current_user_sid() -> Result<String, WindowsTransportError> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the pseudo-handle identifies this process and token points to writable storage.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error());
    }
    // SAFETY: OpenProcessToken returned a new owned token handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    sid_from_token(&token)
}

fn sid_from_token(token: &OwnedHandle) -> Result<String, WindowsTransportError> {
    let mut needed = 0u32;
    // SAFETY: this sizing query intentionally passes a null buffer.
    unsafe {
        GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut needed);
    }
    if needed < std::mem::size_of::<TOKEN_USER>() as u32 || needed > 1024 * 1024 {
        return Err(last_error());
    }
    // TOKEN_USER contains pointers and needs pointer alignment, not Vec<u8>'s alignment.
    let word_count = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buffer = vec![0usize; word_count];
    // SAFETY: the aligned buffer is at least `needed` bytes and the token is valid.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(last_error());
    }
    // SAFETY: successful GetTokenInformation populated this aligned TOKEN_USER.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    sid_to_string(user.User.Sid)
}

fn sid_to_string(sid: PSID) -> Result<String, WindowsTransportError> {
    let mut text = null_mut();
    // SAFETY: the caller obtained a valid SID from a live Windows security buffer.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(last_error());
    }
    // SAFETY: the system returned a NUL-terminated SID string allocated with LocalAlloc.
    let result = unsafe {
        let mut len = 0usize;
        while *text.add(len) != 0 {
            len += 1;
        }
        let result = String::from_utf16(std::slice::from_raw_parts(text, len))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid SID string"));
        LocalFree(text.cast());
        result
    };
    Ok(result?)
}

/// One listening instance for the current user. No existing pipe will be replaced.
pub struct SingleUserServer {
    pipe: NamedPipeServer,
    expected_sid: String,
    name: String,
    sddl: String,
}

impl SingleUserServer {
    /// Create the first local pipe instance with an explicit current-user-only DACL.
    pub fn bind(name: &str) -> Result<Self, WindowsTransportError> {
        check_name(name)?;
        let sid = current_user_sid()?;
        Self::bind_with_acl(name, &sid, format!("D:P(A;;GA;;;{sid})"))
    }

    pub fn bind_service(name: &str, client_sid: &str) -> Result<Self, WindowsTransportError> {
        if current_user_sid()? != SYSTEM_SID {
            return Err(WindowsTransportError::Unauthorized);
        }
        let Some(authority) = client_sid.strip_prefix("S-1-") else {
            return Err(WindowsTransportError::InvalidSid);
        };
        if authority.len() > 180
            || !authority
                .split('-')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(WindowsTransportError::InvalidSid);
        }
        // Do not grant FILE_CREATE_PIPE_INSTANCE (the same bit as FILE_APPEND_DATA).
        let sddl = format!("O:SYD:P(A;;GA;;;SY)(A;;{CLIENT_ACCESS:#x};;;{client_sid})");
        Self::bind_with_acl(name, client_sid, sddl)
    }

    fn bind_with_acl(
        name: &str,
        expected_sid: &str,
        sddl: String,
    ) -> Result<Self, WindowsTransportError> {
        check_name(name)?;
        Ok(Self {
            pipe: create_pipe(name, &sddl, true)?,
            expected_sid: expected_sid.into(),
            name: name.into(),
            sddl,
        })
    }

    /// Keep the pipe name reserved between requests, including failed handshakes.
    /// An error creating a replacement instance stops the listener.
    pub async fn next(&mut self) -> Result<NamedPipeServer, WindowsTransportError> {
        self.pipe.connect().await?;
        let listening = create_pipe(&self.name, &self.sddl, false)?;
        Ok(std::mem::replace(&mut self.pipe, listening))
    }

    pub async fn authenticate(
        &self,
        mut pipe: NamedPipeServer,
    ) -> Result<NamedPipeServer, WindowsTransportError> {
        authenticate(&mut pipe, &self.expected_sid).await?;
        Ok(pipe)
    }

    /// Accept a single client, for standalone users of the preview transport.
    pub async fn accept(mut self) -> Result<NamedPipeServer, WindowsTransportError> {
        self.pipe.connect().await?;
        authenticate(&mut self.pipe, &self.expected_sid).await?;
        Ok(self.pipe)
    }
}

fn create_pipe(
    name: &str,
    sddl: &str,
    first: bool,
) -> Result<NamedPipeServer, WindowsTransportError> {
    let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut descriptor = null_mut();
    // SAFETY: `sddl` is NUL-terminated and descriptor points to writable storage.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(last_error());
    }
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: the descriptor and SECURITY_ATTRIBUTES remain valid for the create call.
    let result = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                name,
                (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
            )
    };
    // SAFETY: the descriptor was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe { LocalFree(descriptor) };
    Ok(result?)
}

async fn authenticate(
    pipe: &mut NamedPipeServer,
    expected_sid: &str,
) -> Result<(), WindowsTransportError> {
    let mut handshake = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(3), pipe.read_exact(&mut handshake))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    if handshake[0] != HANDSHAKE {
        return Err(WindowsTransportError::InvalidHandshake);
    }
    authenticate_client(pipe, expected_sid)
}

fn authenticate_client(
    pipe: &NamedPipeServer,
    expected_sid: &str,
) -> Result<(), WindowsTransportError> {
    // SAFETY: the connected pipe has just read a byte written by its client.
    if unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) } == 0 {
        return Err(last_error());
    }
    // Never await while impersonating: the thread must be reverted before returning.
    let result = (|| {
        let mut token = null_mut();
        // SAFETY: token is valid writable storage and GetCurrentThread returns a pseudo-handle.
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
            return Err(last_error());
        }
        // SAFETY: OpenThreadToken returned an owned handle.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        if sid_from_token(&token)? != expected_sid {
            return Err(WindowsTransportError::Unauthorized);
        }
        Ok(())
    })();
    // A thread that cannot revert must not continue serving privileged requests.
    // SAFETY: this thread is currently impersonating the client.
    if unsafe { RevertToSelf() } == 0 {
        std::process::abort();
    }
    result
}

/// Connect to a local pipe and verify the server user before sending the handshake.
pub async fn connect(
    name: &str,
    expected_sid: &str,
) -> Result<NamedPipeClient, WindowsTransportError> {
    check_name(name)?;
    let mut pipe = ClientOptions::new().open(name)?;
    authenticate_server(&pipe, expected_sid)?;
    pipe.write_all(&[HANDSHAKE]).await?;
    Ok(pipe)
}

pub async fn connect_service(name: &str) -> Result<NamedPipeClient, WindowsTransportError> {
    let mut pipe = open_service_pipe(name)?;
    pipe.write_all(&[HANDSHAKE]).await?;
    Ok(pipe)
}

fn open_service_pipe(name: &str) -> Result<NamedPipeClient, WindowsTransportError> {
    check_name(name)?;
    let path: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: `path` is NUL-terminated. The handle is non-inheritable and opens
    // an existing local pipe with identification-only QoS.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            CLIENT_ACCESS,
            0,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    // SAFETY: CreateFileW returned a new overlapped pipe handle.
    let pipe = unsafe { NamedPipeClient::from_raw_handle(handle) }?;
    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: authenticate the owner of the *opened object*, not a process guessed
    // from a PID. Only a principal with SeRestorePrivilege can assign SYSTEM as owner.
    let result = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32).into());
    }
    let sid = sid_to_string(owner);
    // SAFETY: GetSecurityInfo allocated the descriptor, which owns `owner`.
    unsafe { LocalFree(descriptor) };
    if sid? != SYSTEM_SID {
        return Err(WindowsTransportError::Unauthorized);
    }
    Ok(pipe)
}
fn authenticate_server(
    pipe: &NamedPipeClient,
    expected_sid: &str,
) -> Result<(), WindowsTransportError> {
    let mut pid = 0u32;
    // SAFETY: the pipe handle is connected and pid points to writable storage.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(last_error());
    }
    // SAFETY: this requests limited query access to the reported process.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(last_error());
    }
    // SAFETY: OpenProcess returned a new owned handle.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let mut token = null_mut();
    // SAFETY: process is a valid handle and token points to writable storage.
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error());
    }
    // SAFETY: OpenProcessToken returned a new owned handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    if sid_from_token(&token)? != expected_sid {
        return Err(WindowsTransportError::Unauthorized);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_pipe() -> String {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        format!(
            r"\\.\pipe\pclient-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    #[tokio::test]
    async fn authenticates_current_user_on_both_ends() {
        let name = unique_pipe();
        let server = SingleUserServer::bind(&name).unwrap();
        let sid = current_user_sid().unwrap();
        let client = tokio::spawn(async move { connect(&name, &sid).await });
        let _server_pipe = tokio::time::timeout(std::time::Duration::from_secs(5), server.accept())
            .await
            .unwrap()
            .unwrap();
        let _client_pipe = client.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn rejects_wrong_client_sid() {
        let name = unique_pipe();
        let mut server = SingleUserServer::bind(&name).unwrap();
        server.expected_sid = "S-1-0-0".to_owned();
        let sid = current_user_sid().unwrap();
        let client = tokio::spawn(async move { connect(&name, &sid).await });
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), server.accept())
            .await
            .unwrap();
        assert!(matches!(result, Err(WindowsTransportError::Unauthorized)));
        let _client_pipe = client.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn rejects_wrong_server_sid() {
        let name = unique_pipe();
        let _server = SingleUserServer::bind(&name).unwrap();
        assert!(matches!(
            connect(&name, "S-1-0-0").await,
            Err(WindowsTransportError::Unauthorized)
        ));
    }

    #[test]
    fn refuses_to_replace_an_existing_pipe() {
        let name = unique_pipe();
        let _server = SingleUserServer::bind(&name).unwrap();
        assert!(SingleUserServer::bind(&name).is_err());
    }
}
