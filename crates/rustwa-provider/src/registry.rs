use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;
use tokio::time::timeout;
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::event::is_usable_id;
use crate::{
    CapabilitySet, ConnectRequest, Connected, Connection, ConnectionStatus, DisconnectMode,
    EventStream, OutboundMessage, PairingMethod, Provider, ProviderError, ProviderErrorCode,
    ProviderSwitch, ProviderType, SendOutcome, SessionRef, SwitchState, UnknownOutcome,
    UnknownReason,
};

/// Upper bounds for calls into a provider.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    pub connect: Duration,
    pub send: Duration,
    pub disconnect: Duration,
    pub switch: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(30),
            send: Duration::from_secs(60),
            disconnect: Duration::from_secs(10),
            switch: Duration::from_secs(5),
        }
    }
}

/// The providers of this process, by type.
pub struct ProviderRegistry {
    providers: BTreeMap<ProviderType, Arc<dyn Provider>>,
    switch: Arc<dyn ProviderSwitch>,
    timeouts: Timeouts,
}

impl ProviderRegistry {
    pub fn new(switch: Arc<dyn ProviderSwitch>) -> Self {
        Self {
            providers: BTreeMap::new(),
            switch,
            timeouts: Timeouts::default(),
        }
    }

    #[must_use]
    pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Add a provider. Returns the previous one of the same type.
    pub fn register(&mut self, provider: Arc<dyn Provider>) -> Option<Arc<dyn Provider>> {
        self.providers.insert(provider.provider_type(), provider)
    }

    /// Types that are part of this process, whether switched on or not.
    pub fn types(&self) -> impl Iterator<Item = ProviderType> {
        self.providers.keys().copied()
    }

    fn get(&self, provider: ProviderType) -> Result<&Arc<dyn Provider>, ProviderError> {
        self.providers.get(&provider).ok_or(
            ProviderError::new(ProviderErrorCode::Disabled).with_reason("provider_not_installed"),
        )
    }

    pub fn capabilities(&self, provider: ProviderType) -> Result<CapabilitySet, ProviderError> {
        Ok(self.get(provider)?.capabilities())
    }

    /// Whether the provider is installed and switched on for `session`.
    pub async fn check_enabled(
        &self,
        provider: ProviderType,
        session: SessionRef,
    ) -> Result<(), ProviderError> {
        self.get(provider)?;
        check_switch(&*self.switch, provider, session, self.timeouts.switch).await
    }

    /// Open a connection. Dropping the result closes it.
    pub async fn connect(
        &self,
        provider_type: ProviderType,
        mut request: ConnectRequest,
    ) -> Result<(ProviderConnection, EventStream), ProviderError> {
        let provider = self.get(provider_type)?;
        let capabilities = provider.capabilities();
        if request.session_credentials.is_none()
            && let Some(method) = &request.pairing
        {
            let needed = CapabilitySet::of(&[match method {
                PairingMethod::Qr => crate::Capability::PairingQr,
                PairingMethod::Code { .. } => crate::Capability::PairingCode,
            }]);
            let missing = needed.minus(capabilities);
            if !missing.is_empty() {
                return Err(ProviderError::missing_capabilities(missing));
            }
        }
        let session = request.session;
        check_switch(&*self.switch, provider_type, session, self.timeouts.switch).await?;

        // Fires on timeout, when this future is dropped, and when the connection is dropped.
        let cancel = request.cancel.child_token();
        let guard = cancel.clone().drop_guard();
        request.cancel = cancel.clone();
        let result = timeout(self.timeouts.connect, provider.connect(request))
            .await
            .unwrap_or_else(|_| Err(ProviderErrorCode::Timeout.into()));
        let Connected { connection, events } = result.inspect_err(|error| {
            tracing::info!(
                provider = provider_type.as_str(), tenant_id = %session.tenant_id,
                session_id = %session.session_id, %error, "provider connect failed"
            );
        })?;
        Ok((
            ProviderConnection {
                connection,
                provider_type,
                capabilities,
                session,
                switch: Arc::clone(&self.switch),
                timeouts: self.timeouts,
                stats: Mutex::default(),
                cancel,
                _guard: guard,
            },
            events,
        ))
    }
}

async fn check_switch(
    switch: &dyn ProviderSwitch,
    provider: ProviderType,
    session: SessionRef,
    limit: Duration,
) -> Result<(), ProviderError> {
    match timeout(limit, switch.state(provider, session)).await {
        Ok(SwitchState::On) => Ok(()),
        Ok(SwitchState::Off) => {
            Err(ProviderError::new(ProviderErrorCode::Disabled).with_reason("switched_off"))
        }
        Ok(SwitchState::Unreadable) | Err(_) => {
            Err(ProviderError::new(ProviderErrorCode::Unavailable).with_reason("switch_unreadable"))
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Stats {
    accepted: u64,
    not_sent: u64,
    unknown: u64,
    last_error: Option<ProviderErrorCode>,
}

/// State of a connection for support and the dashboard. Built from closed sets of values and
/// counters, so it is safe to show and to log.
#[derive(Debug, Clone, Serialize)]
pub struct Diagnostics {
    pub provider_type: ProviderType,
    /// Nothing is really sent.
    pub simulated: bool,
    pub capabilities: CapabilitySet,
    pub status: ConnectionStatus,
    pub messages_accepted: u64,
    pub messages_not_sent: u64,
    pub messages_unknown: u64,
    /// Code of the most recent message that was not accepted.
    pub last_error: Option<ProviderErrorCode>,
}

/// An open connection with all checks in front of it. Dropping it closes the connection.
pub struct ProviderConnection {
    connection: Arc<dyn Connection>,
    provider_type: ProviderType,
    capabilities: CapabilitySet,
    session: SessionRef,
    switch: Arc<dyn ProviderSwitch>,
    timeouts: Timeouts,
    stats: Mutex<Stats>,
    cancel: CancellationToken,
    _guard: DropGuard,
}

impl fmt::Debug for ProviderConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderConnection")
            .field("provider_type", &self.provider_type)
            .field("session", &self.session)
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl ProviderConnection {
    pub fn provider_type(&self) -> ProviderType {
        self.provider_type
    }

    pub fn session(&self) -> SessionRef {
        self.session
    }

    pub fn capabilities(&self) -> CapabilitySet {
        self.capabilities
    }

    pub fn status(&self) -> ConnectionStatus {
        self.connection.status()
    }

    /// Send one message, at most once.
    ///
    /// Content, capabilities, and the switch are checked first; a refusal there is `NotSent` and
    /// never reaches the provider. If the caller drops this future after that, the result is
    /// unknown and must be recorded as such.
    pub async fn send(&self, message: &OutboundMessage) -> SendOutcome {
        let outcome = match self.admit(message).await {
            Ok(()) => self.dispatch(message).await,
            Err(err) => SendOutcome::NotSent(err),
        };
        self.record(&outcome);
        outcome
    }

    async fn admit(&self, message: &OutboundMessage) -> Result<(), ProviderError> {
        message.validate()?;
        let missing = message.required_capabilities().minus(self.capabilities);
        if !missing.is_empty() {
            return Err(ProviderError::missing_capabilities(missing));
        }
        check_switch(
            &*self.switch,
            self.provider_type,
            self.session,
            self.timeouts.switch,
        )
        .await?;
        if self.cancel.is_cancelled() {
            return Err(ProviderErrorCode::NotConnected.into());
        }
        Ok(())
    }

    /// Anything the provider leaves unclear becomes `Unknown`.
    async fn dispatch(&self, message: &OutboundMessage) -> SendOutcome {
        match timeout(self.timeouts.send, self.connection.send(message)).await {
            Err(_) => SendOutcome::Unknown(UnknownOutcome::new(UnknownReason::Timeout)),
            Ok(SendOutcome::Accepted(a)) if !is_usable_id(&a.external_id) => {
                SendOutcome::Unknown(UnknownOutcome::new(UnknownReason::UnclearAnswer))
            }
            Ok(SendOutcome::Unknown(mut unknown)) => {
                unknown.external_id = unknown.external_id.filter(|id| is_usable_id(id));
                SendOutcome::Unknown(unknown)
            }
            Ok(SendOutcome::NotSent(err)) => err.into(),
            Ok(outcome) => outcome,
        }
    }

    fn record(&self, outcome: &SendOutcome) {
        let error = {
            let mut stats = self.stats.lock().unwrap_or_else(PoisonError::into_inner);
            let error = match outcome {
                SendOutcome::Accepted(_) => {
                    stats.accepted += 1;
                    return;
                }
                SendOutcome::NotSent(err) => {
                    stats.not_sent += 1;
                    err.clone()
                }
                SendOutcome::Unknown(unknown) => {
                    stats.unknown += 1;
                    unknown.error()
                }
            };
            stats.last_error = Some(error.code());
            error
        };
        tracing::info!(
            provider = self.provider_type.as_str(), tenant_id = %self.session.tenant_id,
            session_id = %self.session.session_id, %error, "message not accepted"
        );
    }

    /// Close the connection. Works with the switch off. When the provider does not finish in time
    /// the connection is cancelled, and after a `Logout` the phone may still be linked.
    pub async fn disconnect(&self, mode: DisconnectMode) -> Result<(), ProviderError> {
        let result = timeout(self.timeouts.disconnect, self.connection.disconnect(mode))
            .await
            .unwrap_or_else(|_| Err(ProviderErrorCode::Timeout.into()));
        self.cancel.cancel();
        result
    }

    pub fn diagnostics(&self) -> Diagnostics {
        let stats = *self.stats.lock().unwrap_or_else(PoisonError::into_inner);
        Diagnostics {
            provider_type: self.provider_type,
            simulated: self.provider_type.is_simulated(),
            capabilities: self.capabilities,
            status: self.status(),
            messages_accepted: stats.accepted,
            messages_not_sent: stats.not_sent,
            messages_unknown: stats.unknown,
            last_error: stats.last_error,
        }
    }
}
