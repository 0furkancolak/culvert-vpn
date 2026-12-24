//! The `address` setting: a single address, or one of each address family in a list.

use std::fmt;

use serde::Deserializer;
use serde::de::{Error, SeqAccess, Visitor};

use crate::ip_net::IpNet;

pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<IpNet>, D::Error> {
    deserializer.deserialize_any(AddressesVisitor)
}

struct AddressesVisitor;

impl<'de> Visitor<'de> for AddressesVisitor {
    type Value = Vec<IpNet>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an address such as 10.7.0.1/24, or a list with one IPv4 and one IPv6 address")
    }

    fn visit_str<E: Error>(self, text: &str) -> Result<Self::Value, E> {
        parse(text).map(|address| vec![address])
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Self::Value, A::Error> {
        let mut addresses: Vec<IpNet> = Vec::new();
        while let Some(text) = list.next_element::<String>()? {
            let address = parse(&text)?;
            if addresses.iter().any(|earlier| earlier.address().is_ipv4() == address.address().is_ipv4()) {
                return Err(A::Error::custom("address accepts at most one IPv4 and one IPv6 address"));
            }
            addresses.push(address);
        }
        if addresses.is_empty() {
            return Err(A::Error::custom("address needs at least one address"));
        }
        Ok(addresses)
    }
}

fn parse<E: Error>(text: &str) -> Result<IpNet, E> {
    text.parse().map_err(|error: anyhow::Error| E::custom(format!("{error:#}")))
}
