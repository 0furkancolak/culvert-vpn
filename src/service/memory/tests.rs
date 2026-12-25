use super::*;

#[test]
fn endpoints_survive_and_damage_is_harmless() {
    let directory = tempfile::tempdir().unwrap();
    let own_key = keys::public_key_of(&keys::generate());
    let mut memory = EndpointMemory::new(directory.path(), &own_key);
    assert_eq!(memory.load(), []);

    let endpoints = [(keys::public_key_of(&keys::generate()), "192.0.2.7:4000".parse().unwrap())];
    memory.save(&endpoints);
    assert_eq!(EndpointMemory::new(directory.path(), &own_key).load(), endpoints);

    fs::write(&memory.path, "{\"not a key\": \"192.0.2.7:4000\"}").unwrap();
    assert_eq!(memory.load(), []);
}
