#[cfg(windows)]
pub const OWNER_SID_ENV: &str = "CONCORD_HOME_OWNER_SID";
pub const SID_MAX_SUB_AUTHORITIES: usize = 15;
#[cfg(any(windows, test))]
const REPARSE_TAG_NAME_SURROGATE: u32 = 0x2000_0000;

const SYSTEM_SID: &str = "S-1-5-18";
const LOCAL_SERVICE_SID: &str = "S-1-5-19";
const NETWORK_SERVICE_SID: &str = "S-1-5-20";
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AceKind {
    Allow,
    Deny,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirAce {
    pub sid: String,
    pub kind: AceKind,
    pub grants_dir_write: bool,
    pub blocks_dir_write: bool,
}

pub fn same_sid(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

pub fn is_service_sid(sid: &str) -> bool {
    same_sid(sid, SYSTEM_SID)
        || same_sid(sid, LOCAL_SERVICE_SID)
        || same_sid(sid, NETWORK_SERVICE_SID)
}

pub fn parse_owner_sid(value: &str) -> Option<String> {
    let rest = value
        .strip_prefix("S-1-")
        .or_else(|| value.strip_prefix("s-1-"))?;
    let mut parts = rest.split('-');
    let authority = parts.next()?;
    if authority.is_empty() || !authority.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut subauthorities = 0usize;
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        subauthorities += 1;
        if subauthorities > SID_MAX_SUB_AUTHORITIES {
            return None;
        }
    }
    if subauthorities == 0 || is_service_sid(value) {
        return None;
    }
    Some(value.to_ascii_uppercase())
}

/// Accepts a home root owned by `owner_sid`, or owned by `BUILTIN\Administrators` when its DACL
/// explicitly grants `owner_sid` directory write rights without a matching deny ACE.
pub fn is_valid_root_security(
    owner_sid: &str,
    root_owner: Option<&str>,
    aces: Option<&[DirAce]>,
) -> bool {
    let Some(root_owner) = root_owner else {
        return false;
    };
    if same_sid(root_owner, owner_sid) {
        return true;
    }
    if !same_sid(root_owner, ADMINISTRATORS_SID) {
        return false;
    }
    let Some(aces) = aces else {
        return false;
    };
    let denied = aces.iter().any(|ace| {
        ace.kind == AceKind::Deny && ace.blocks_dir_write && same_sid(&ace.sid, owner_sid)
    });
    if denied {
        return false;
    }
    aces.iter().any(|ace| {
        ace.kind == AceKind::Allow && ace.grants_dir_write && same_sid(&ace.sid, owner_sid)
    })
}

#[cfg(any(windows, test))]
pub fn is_name_surrogate_reparse_tag(is_reparse: bool, reparse_tag: u32) -> bool {
    is_reparse && (reparse_tag & REPARSE_TAG_NAME_SURROGATE != 0)
}

#[cfg(any(windows, test))]
pub fn is_allowed_file_owner(
    file_owner: Option<&str>,
    expected_owner: Option<&str>,
    root_owner: Option<&str>,
    process_user: &str,
    process_default_owner: &str,
) -> bool {
    let Some(owner) = file_owner else {
        return false;
    };
    if same_sid(owner, process_user) || same_sid(owner, process_default_owner) {
        return true;
    }
    if let Some(expected) = expected_owner {
        return same_sid(owner, expected);
    }
    if let Some(root) = root_owner {
        return same_sid(owner, root);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";
    const OTHER: &str = "S-1-5-21-1004336348-1177238915-682003330-1002";
    const TRUSTED_INSTALLER: &str =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    fn allow(sid: &str, write: bool) -> DirAce {
        DirAce {
            sid: sid.to_string(),
            kind: AceKind::Allow,
            grants_dir_write: write,
            blocks_dir_write: false,
        }
    }

    fn deny(sid: &str, write: bool) -> DirAce {
        DirAce {
            sid: sid.to_string(),
            kind: AceKind::Deny,
            grants_dir_write: false,
            blocks_dir_write: write,
        }
    }

    #[test]
    fn parses_user_sids_and_rejects_service_or_malformed_sids() {
        assert_eq!(parse_owner_sid(USER).as_deref(), Some(USER));
        assert_eq!(
            parse_owner_sid(&USER.to_ascii_lowercase()).as_deref(),
            Some(USER)
        );
        for bad in [
            "",
            "S-1-5",
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-2-5-21-1",
            "S-1-5-21-abc",
            "S-1-5-21-1 ",
        ] {
            assert_eq!(parse_owner_sid(bad), None, "{bad:?}");
        }
        let too_many = format!("S-1-5-{}", vec!["1"; 16].join("-"));
        assert_eq!(parse_owner_sid(&too_many), None);
    }

    #[test]
    fn root_security_accepts_owner_or_admin_granting_owner_and_rejects_system_dirs() {
        assert!(is_valid_root_security(USER, Some(USER), None));
        assert!(is_valid_root_security(
            USER,
            Some(&USER.to_ascii_lowercase()),
            Some(&[])
        ));
        assert!(is_valid_root_security(
            USER,
            Some(ADMINISTRATORS_SID),
            Some(&[allow(SYSTEM_SID, true), allow(USER, true)])
        ));
        assert!(!is_valid_root_security(
            USER,
            Some(ADMINISTRATORS_SID),
            Some(&[allow(USER, true), deny(USER, true)])
        ));
        assert!(!is_valid_root_security(
            USER,
            Some(ADMINISTRATORS_SID),
            Some(&[allow(USER, false), allow(ADMINISTRATORS_SID, true)])
        ));
        assert!(!is_valid_root_security(
            USER,
            Some(ADMINISTRATORS_SID),
            None
        ));
        for foreign in [TRUSTED_INSTALLER, SYSTEM_SID, OTHER] {
            assert!(
                !is_valid_root_security(USER, Some(foreign), Some(&[allow(USER, true)])),
                "{foreign}"
            );
        }
        assert!(!is_valid_root_security(
            USER,
            None,
            Some(&[allow(USER, true)])
        ));
    }

    #[test]
    fn file_owner_policy_allows_process_and_expected_owner_but_rejects_foreign() {
        assert!(is_allowed_file_owner(
            Some(USER),
            Some(USER),
            Some(USER),
            SYSTEM_SID,
            ADMINISTRATORS_SID
        ));
        assert!(is_allowed_file_owner(
            Some(SYSTEM_SID),
            Some(USER),
            Some(USER),
            SYSTEM_SID,
            ADMINISTRATORS_SID
        ));
        assert!(is_allowed_file_owner(
            Some(ADMINISTRATORS_SID),
            Some(USER),
            Some(USER),
            SYSTEM_SID,
            ADMINISTRATORS_SID
        ));
        assert!(!is_allowed_file_owner(
            Some(TRUSTED_INSTALLER),
            Some(USER),
            Some(USER),
            SYSTEM_SID,
            ADMINISTRATORS_SID
        ));
        assert!(!is_allowed_file_owner(
            Some(OTHER),
            Some(USER),
            Some(USER),
            SYSTEM_SID,
            ADMINISTRATORS_SID
        ));
        assert!(!is_allowed_file_owner(
            Some(ADMINISTRATORS_SID),
            Some(USER),
            Some(USER),
            SYSTEM_SID,
            SYSTEM_SID
        ));
        assert!(is_allowed_file_owner(
            Some(ADMINISTRATORS_SID),
            Some(USER),
            Some(USER),
            USER,
            ADMINISTRATORS_SID
        ));
        assert!(is_allowed_file_owner(
            Some(USER),
            None,
            Some(USER),
            SYSTEM_SID,
            ADMINISTRATORS_SID
        ));
        assert!(!is_allowed_file_owner(
            Some(OTHER),
            None,
            Some(USER),
            SYSTEM_SID,
            ADMINISTRATORS_SID
        ));
        assert!(!is_allowed_file_owner(
            None,
            Some(USER),
            Some(USER),
            SYSTEM_SID,
            ADMINISTRATORS_SID
        ));
    }

    #[test]
    fn reparse_tag_policy_matches_name_surrogates_and_allows_cloud_or_wof() {
        assert!(is_name_surrogate_reparse_tag(true, 0xA000_0003));
        assert!(is_name_surrogate_reparse_tag(true, 0xA000_000C));
        assert!(!is_name_surrogate_reparse_tag(false, 0xA000_0003));
        assert!(!is_name_surrogate_reparse_tag(true, 0x9000_601A));
        assert!(!is_name_surrogate_reparse_tag(true, 0x8000_0017));
        assert!(!is_name_surrogate_reparse_tag(true, 0x8000_0013));
    }
}
