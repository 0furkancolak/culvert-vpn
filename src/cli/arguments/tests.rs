use super::*;

const KNOWN: &[KnownOption] = &[("--json", OptionKind::Flag), ("--devices", OptionKind::WithValue)];

fn split(words: &[&str]) -> Result<Arguments> {
    Arguments::split(&words.iter().map(OsString::from).collect::<Vec<_>>(), KNOWN)
}

#[test]
fn options_and_operands_may_be_mixed() {
    let arguments = split(&["a", "--devices", "3", "b", "--json"]).unwrap();
    assert_eq!(arguments.operands, ["a", "b"]);
    assert!(arguments.has("--json"));
    assert_eq!(arguments.value("--devices").unwrap(), Some(OsStr::new("3")));
}

#[test]
fn mistakes_are_explained() {
    assert!(split(&["--xml"]).unwrap_err().to_string().contains("unknown option"));
    assert!(split(&["--devices"]).unwrap_err().to_string().contains("needs a value"));
    let twice = split(&["--devices", "3", "--devices", "4"]).unwrap();
    assert!(twice.value("--devices").unwrap_err().to_string().contains("twice"));
}
