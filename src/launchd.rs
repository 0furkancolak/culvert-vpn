//! The description of a macOS background service. It is only printed, never installed.

use std::path::Path;

pub const LABEL: &str = "culvert-vpn";

/// A launchd property list that runs `config_file` as root from the start of the system.
pub fn property_list(program: &Path, config_file: &Path, log_file: &Path) -> String {
    let [program, config_file, log_file] =
        [program, config_file, log_file].map(|path| escape(&path.to_string_lossy()));
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!--
To install: save this as /Library/LaunchDaemons/{LABEL}.plist, owned by root:wheel, then run
  sudo launchctl bootstrap system /Library/LaunchDaemons/{LABEL}.plist
To remove:
  sudo launchctl bootout system/{LABEL}
-->
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
  <key>Label</key>
  <string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{program}</string>
    <string>run</string>
    <string>{config_file}</string>
    <string>--log-file</string>
    <string>{log_file}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
</dict>
</plist>"
    )
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

#[cfg(test)]
mod tests;
