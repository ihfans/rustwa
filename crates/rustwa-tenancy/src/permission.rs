//! Central list of permissions, roles, and the role to permission mapping.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

macro_rules! string_enum {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident => $text:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name { $($(#[$vmeta])* $variant,)+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant,)+];

            pub const fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text,)+ }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = ();
            fn from_str(s: &str) -> Result<Self, ()> {
                match s { $($text => Ok($name::$variant),)+ _ => Err(()) }
            }
        }
    };
}

string_enum! {
    /// Granular permission. The string form is part of the public API.
    Permission {
        SessionRead => "session.read",
        SessionCreate => "session.create",
        SessionDelete => "session.delete",
        SessionConnect => "session.connect",
        MessageSend => "message.send",
        MessageRead => "message.read",
        ContactRead => "contact.read",
        ContactWrite => "contact.write",
        ContactImport => "contact.import",
        ContactExport => "contact.export",
        ContactDelete => "contact.delete",
        SegmentManage => "segment.manage",
        TagManage => "tag.manage",
        CampaignRead => "campaign.read",
        CampaignCreate => "campaign.create",
        CampaignApprove => "campaign.approve",
        CampaignSend => "campaign.send",
        CampaignCancel => "campaign.cancel",
        TemplateManage => "template.manage",
        ScheduleManage => "schedule.manage",
        AutomationManage => "automation.manage",
        InboxRead => "inbox.read",
        InboxReply => "inbox.reply",
        WebhookManage => "webhook.manage",
        NotificationManage => "notification.manage",
        ApiKeyManage => "api_key.manage",
        UserManage => "user.manage",
        UsageRead => "usage.read",
        BillingManage => "billing.manage",
        AuditRead => "audit.read",
        AuditStream => "audit.stream",
        SecurityManage => "security.manage",
        ApprovalDecide => "approval.decide",
        PlatformTenantRead => "platform.tenant.read",
        PlatformTenantManage => "platform.tenant.manage",
        PlatformUserRead => "platform.user.read",
        PlatformImpersonate => "platform.impersonate",
        PlatformKillswitch => "platform.killswitch",
        PlatformBilling => "platform.billing",
        PlatformSecurity => "platform.security",
        PlatformKeys => "platform.keys",
        PlatformBackup => "platform.backup",
    }
}

string_enum! {
    /// Role inside one tenant.
    TenantRole {
        Owner => "owner",
        Admin => "admin",
        Developer => "developer",
        Marketer => "marketer",
        Agent => "agent",
        Approver => "approver",
        Viewer => "viewer",
    }
}

string_enum! {
    /// Role on the whole instance.
    PlatformRole {
        Owner => "platform_owner",
        Admin => "platform_admin",
        Support => "platform_support",
        Billing => "platform_billing",
        Viewer => "platform_viewer",
    }
}

impl Permission {
    /// Platform permissions are granted by platform roles only.
    pub fn is_platform(self) -> bool {
        self.as_str().starts_with("platform.")
    }

    /// Permissions an API key may hold. Identity, billing, security, and approval decisions
    /// always need a signed-in person.
    pub fn grantable_to_api_key(self) -> bool {
        !self.is_platform()
            && !matches!(
                self,
                Permission::ApiKeyManage
                    | Permission::UserManage
                    | Permission::BillingManage
                    | Permission::SecurityManage
                    | Permission::ApprovalDecide
            )
    }
}

/// All permissions that belong to tenants.
pub fn tenant_permissions() -> impl Iterator<Item = Permission> {
    Permission::ALL.iter().copied().filter(|p| !p.is_platform())
}

impl TenantRole {
    pub fn permissions(self) -> BTreeSet<Permission> {
        use Permission as P;
        match self {
            TenantRole::Owner => tenant_permissions().collect(),
            TenantRole::Admin => tenant_permissions()
                .filter(|p| *p != P::BillingManage)
                .collect(),
            TenantRole::Developer => BTreeSet::from([
                P::SessionRead,
                P::SessionCreate,
                P::SessionDelete,
                P::SessionConnect,
                P::MessageSend,
                P::MessageRead,
                P::ContactRead,
                P::TemplateManage,
                P::WebhookManage,
                P::NotificationManage,
                P::ApiKeyManage,
                P::UsageRead,
            ]),
            TenantRole::Marketer => BTreeSet::from([
                P::SessionRead,
                P::ContactRead,
                P::ContactWrite,
                P::ContactImport,
                P::SegmentManage,
                P::TagManage,
                P::CampaignRead,
                P::CampaignCreate,
                P::CampaignSend,
                P::CampaignCancel,
                P::TemplateManage,
                P::ScheduleManage,
                P::UsageRead,
            ]),
            TenantRole::Agent => BTreeSet::from([
                P::SessionRead,
                P::MessageSend,
                P::MessageRead,
                P::ContactRead,
                P::ContactWrite,
                P::InboxRead,
                P::InboxReply,
            ]),
            TenantRole::Approver => BTreeSet::from([
                P::ContactRead,
                P::CampaignRead,
                P::CampaignApprove,
                P::ApprovalDecide,
                P::UsageRead,
            ]),
            TenantRole::Viewer => BTreeSet::from([
                P::SessionRead,
                P::ContactRead,
                P::CampaignRead,
                P::UsageRead,
            ]),
        }
    }
}

impl PlatformRole {
    pub fn permissions(self) -> BTreeSet<Permission> {
        use Permission as P;
        match self {
            PlatformRole::Owner => Permission::ALL
                .iter()
                .copied()
                .filter(|p| p.is_platform())
                .collect(),
            PlatformRole::Admin => BTreeSet::from([
                P::PlatformTenantRead,
                P::PlatformTenantManage,
                P::PlatformUserRead,
                P::PlatformImpersonate,
                P::PlatformKillswitch,
                P::PlatformBilling,
                P::PlatformSecurity,
            ]),
            PlatformRole::Billing => BTreeSet::from([P::PlatformTenantRead, P::PlatformBilling]),
            PlatformRole::Support => BTreeSet::from([P::PlatformTenantRead, P::PlatformUserRead]),
            PlatformRole::Viewer => BTreeSet::from([P::PlatformTenantRead]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_round_trip_and_are_unique() {
        let mut seen = BTreeSet::new();
        for p in Permission::ALL {
            assert_eq!(p.as_str().parse(), Ok(*p));
            assert!(seen.insert(p.as_str()), "duplicate {p}");
        }
        for r in TenantRole::ALL {
            assert_eq!(r.as_str().parse(), Ok(*r));
        }
        for r in PlatformRole::ALL {
            assert_eq!(r.as_str().parse(), Ok(*r));
        }
        assert!("root".parse::<TenantRole>().is_err());
    }

    #[test]
    fn tenant_roles_never_grant_platform_permissions() {
        for r in TenantRole::ALL {
            assert!(r.permissions().iter().all(|p| !p.is_platform()), "{r}");
        }
        for r in PlatformRole::ALL {
            assert!(r.permissions().iter().all(|p| p.is_platform()), "{r}");
        }
    }

    #[test]
    fn only_owner_and_admin_manage_users() {
        for r in TenantRole::ALL {
            assert_eq!(
                r.permissions().contains(&Permission::UserManage),
                matches!(r, TenantRole::Owner | TenantRole::Admin),
                "{r}"
            );
        }
    }

    #[test]
    fn api_keys_cannot_manage_identity() {
        for p in [
            Permission::UserManage,
            Permission::ApiKeyManage,
            Permission::SecurityManage,
            Permission::PlatformTenantRead,
        ] {
            assert!(!p.grantable_to_api_key(), "{p}");
        }
        assert!(Permission::MessageSend.grantable_to_api_key());
    }
}
