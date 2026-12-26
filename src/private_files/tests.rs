use std::fs;

use super::*;

#[test]
fn new_files_are_private_and_existing_ones_are_kept() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("secret");
    drop(create_file(&path).unwrap());
    assert!(!is_open_to_others(&fs::File::open(&path).unwrap()).unwrap());

    fs::write(&path, "precious").unwrap();
    assert!(create_file(&path).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "precious");
}

#[test]
fn a_new_folder_is_private() {
    let directory = tempfile::tempdir().unwrap();
    let folder = directory.path().join("device");
    create_directory(&folder).unwrap();
    assert!(create_directory(&folder).is_err());
    assert_folder_is_private(&folder);
}

#[cfg(unix)]
fn assert_folder_is_private(folder: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(fs::metadata(folder).unwrap().permissions().mode() & 0o777, 0o700);
}

/// An ordinary file in the folder gets its access from there, even if everybody may read the parent.
#[cfg(windows)]
fn assert_folder_is_private(folder: &std::path::Path) {
    share_with_everyone(folder.parent().unwrap());
    let file = folder.join("ordinary");
    fs::write(&file, "text").unwrap();
    assert!(!is_open_to_others(&fs::File::open(&file).unwrap()).unwrap());
}

#[cfg(windows)]
#[test]
fn a_private_file_ignores_a_shared_folder_and_sharing_is_noticed() {
    let directory = tempfile::tempdir().unwrap();
    share_with_everyone(directory.path());
    let is_open =
        |name: &str| is_open_to_others(&fs::File::open(directory.path().join(name)).unwrap()).unwrap();
    drop(create_file(&directory.path().join("private")).unwrap());
    assert!(!is_open("private"));
    fs::write(directory.path().join("ordinary"), "text").unwrap();
    assert!(is_open("ordinary"));

    share_with_everyone(&directory.path().join("private"));
    assert!(is_open("private"));
}

#[cfg(unix)]
pub fn share_with_everyone(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}

/// `S-1-1-0` is everyone, in every language of Windows.
#[cfg(windows)]
pub fn share_with_everyone(path: &std::path::Path) {
    let rights = if path.is_dir() { "*S-1-1-0:(OI)(CI)R" } else { "*S-1-1-0:R" };
    let output = std::process::Command::new("icacls").arg(path).args(["/grant", rights]).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
}
