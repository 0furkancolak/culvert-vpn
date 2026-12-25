use super::*;

#[test]
fn full_log_file_is_kept_once_under_another_name() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vpn.log");
    let mut log = LogFile::with_max_size(path.clone(), 10).unwrap();
    ["first\n", "second\n", "third\n"].iter().for_each(|line| log.append(line));
    assert_eq!(fs::read_to_string(&path).unwrap(), "third\n");
    assert_eq!(fs::read_to_string(directory.path().join("vpn.log.1")).unwrap(), "second\n");
}

#[test]
fn reopened_log_file_goes_on_at_its_end() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vpn.log");
    for line in ["before\n", "after\n"] {
        LogFile::open(path.clone()).unwrap().append(line);
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), "before\nafter\n");
}
