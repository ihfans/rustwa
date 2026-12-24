use std::collections::HashSet;
use std::sync::{PoisonError, RwLock};

use crate::{BoxFuture, ProviderType, SessionRef};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchState {
    On,
    Off,
    /// The setting cannot be read right now. Treated as off, but worth retrying.
    Unreadable,
}

/// Kill switch, asked before every connect and every send.
///
/// Turning a provider off does not close connections by itself: whoever owns them must do that.
pub trait ProviderSwitch: Send + Sync {
    fn state(&self, provider: ProviderType, session: SessionRef) -> BoxFuture<'_, SwitchState>;
}

/// Switch per provider type, held in memory. Everything is on at first.
#[derive(Debug, Default)]
pub struct StaticSwitch {
    off: RwLock<HashSet<ProviderType>>,
}

impl StaticSwitch {
    pub fn set(&self, provider: ProviderType, on: bool) {
        let mut off = self.off.write().unwrap_or_else(PoisonError::into_inner);
        if on {
            off.remove(&provider);
        } else {
            off.insert(provider);
        }
    }
}

impl ProviderSwitch for StaticSwitch {
    fn state(&self, provider: ProviderType, _: SessionRef) -> BoxFuture<'_, SwitchState> {
        let off = self
            .off
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&provider);
        Box::pin(async move {
            if off {
                SwitchState::Off
            } else {
                SwitchState::On
            }
        })
    }
}
