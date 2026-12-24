use std::fmt;

use serde::{Serialize, Serializer};

macro_rules! capabilities {
    ($($(#[$meta:meta])* $variant:ident => $name:literal,)*) => {
        /// Something a provider can or cannot do. The names are part of the public API.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[non_exhaustive]
        pub enum Capability {
            $($(#[$meta])* $variant,)*
        }

        impl Capability {
            pub const ALL: &'static [Capability] = &[$(Capability::$variant,)*];

            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Capability::$variant => $name,)*
                }
            }
        }
    };
}

capabilities! {
    SendText => "send_text",
    /// Images, video, audio, documents, and stickers.
    SendMedia => "send_media",
    SendLocation => "send_location",
    SendContact => "send_contact",
    /// Messages from templates approved by the platform.
    Templates => "templates",
    InteractiveButtons => "interactive_buttons",
    Reactions => "reactions",
    /// Quoting an earlier message.
    Replies => "replies",
    /// Sending to group chats.
    Groups => "groups",
    ReceiveMessages => "receive_messages",
    /// Reports that a message was read.
    ReadReceipts => "read_receipts",
    PairingQr => "pairing_qr",
    PairingCode => "pairing_code",
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Capability {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Set of capabilities, serialized as a list of names.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct CapabilitySet(u32);

impl CapabilitySet {
    pub const EMPTY: Self = Self(0);

    pub const fn of(list: &[Capability]) -> Self {
        let mut bits = 0;
        let mut i = 0;
        while i < list.len() {
            bits |= 1 << list[i] as u32;
            i += 1;
        }
        Self(bits)
    }

    pub const fn all() -> Self {
        Self::of(Capability::ALL)
    }

    #[must_use]
    pub const fn with(self, capability: Capability) -> Self {
        Self(self.0 | 1 << capability as u32)
    }

    #[must_use]
    pub const fn without(self, capability: Capability) -> Self {
        Self(self.0 & !(1 << capability as u32))
    }

    /// Everything in `self` that is not in `other`.
    #[must_use]
    pub const fn minus(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub const fn contains(self, capability: Capability) -> bool {
        self.0 & 1 << capability as u32 != 0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn iter(self) -> impl Iterator<Item = Capability> {
        Capability::ALL
            .iter()
            .copied()
            .filter(move |c| self.contains(*c))
    }
}

impl fmt::Debug for CapabilitySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl Serialize for CapabilitySet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_stable() {
        let names: Vec<_> = Capability::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            names,
            [
                "send_text",
                "send_media",
                "send_location",
                "send_contact",
                "templates",
                "interactive_buttons",
                "reactions",
                "replies",
                "groups",
                "receive_messages",
                "read_receipts",
                "pairing_qr",
                "pairing_code",
            ]
        );
    }

    #[test]
    fn set_operations() {
        let set = CapabilitySet::of(&[Capability::Groups, Capability::SendText]);
        assert!(set.contains(Capability::Groups) && !set.contains(Capability::Reactions));
        assert_eq!(
            serde_json::to_value(set).unwrap(),
            serde_json::json!(["send_text", "groups"])
        );
        assert!(set.minus(CapabilitySet::all()).is_empty());
        assert_eq!(set.with(Capability::Reactions).minus(set).iter().count(), 1);
        assert_eq!(
            set.without(Capability::Groups),
            CapabilitySet::of(&[Capability::SendText])
        );
    }
}
