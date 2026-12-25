use super::*;
use crate::doctor::Verdict;

#[test]
fn drops_point_to_the_wrong_setting() {
    let drops = [("unknown peer".to_owned(), 4), ("replayed".to_owned(), 1)].into();
    let findings = explain_drops(&drops);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].text.contains("4 dropped") && findings[0].text.contains("public_key"));
}

#[test]
fn missing_handshake_is_a_problem() {
    let mut peer: PeerStatus = serde_json::from_str(
        r#"{"public_key":"K","endpoint":"192.0.2.1:7","endpoint_name":null,"allowed_ips":[],
            "last_handshake_seconds":null,"sent_bytes":0,"received_bytes":0}"#,
    )
    .unwrap();
    assert!(explain_connection("hub", &peer).text.contains("192.0.2.1:7"));
    peer.last_handshake_seconds = Some(3);
    assert_eq!(explain_connection("hub", &peer).verdict, Verdict::Fine);
}
