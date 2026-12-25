use super::*;

#[test]
fn property_list_runs_the_config_and_escapes_paths() {
    let list = property_list(
        Path::new("/usr/local/bin/culvert-vpn"),
        Path::new("/etc/a&b/<vpn>.toml"),
        Path::new("/var/log/culvert-vpn.log"),
    );
    assert!(list.contains("<string>/etc/a&amp;b/&lt;vpn&gt;.toml</string>"), "{list}");
    assert!(list.contains("<string>--log-file</string>\n    <string>/var/log/culvert-vpn.log</string>"));
}
