//! Files and folders that only their owner may open. Root, or the administrators and the system on
//! Windows, can always open them too.

#[cfg_attr(unix, path = "private_files/unix.rs")]
#[cfg_attr(windows, path = "private_files/windows.rs")]
mod platform;

pub use platform::{HOW_TO_FIX, create_directory, create_file, is_open_to_others};

#[cfg(test)]
pub(crate) mod tests;
