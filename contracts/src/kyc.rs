use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, Address, BytesN, Env, IntoVal,
    InvokeError, Symbol, Val, Vec,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum KycError {
    /// KYC module has not been configured.
    NotConfigured = 1,
    /// Account is not verified under the configured KYC policy.
    AccountNotVerified = 2,
    /// Provided proof/signature is invalid.
    InvalidProof = 3,
    /// KYC oracle is unavailable or invocation failed.
    OracleUnavailable = 4,
    /// Caller is not authorized.
    Unauthorized = 5,
    /// Account is already verified.
    AlreadyVerified = 6,
    /// Proof has expired.
    ProofExpired = 7,
    /// Issuer is not trusted/valid.
    InvalidIssuer = 8,
    /// Rate limit exceeded.
    RateLimited = 9,
    /// Account is suspended.
    AccountSuspended = 10,
    /// KYC module is already configured.
    AlreadyConfigured = 11,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[contracttype]
pub enum KycStatus {
    Unknown,
    Pending,
    Verified,
    Rejected,
    Suspended,
}

#[derive(Clone)]
#[contracttype]
pub struct KycConfig {
    pub admin: Address,
    pub oracle_address: Address,
    pub use_oracle: bool,
    pub proof_validity_period: u64,
    pub last_check_ledger: u64,
}

#[derive(Clone)]
#[contracttype]
pub struct KycRecord {
    pub account: Address,
    pub status: KycStatus,
    pub verified_at: u64,
    pub issuer: Address,
    pub expiry: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[contracttype]
pub struct KycResult {
    pub sender_verified: bool,
    pub recipient_verified: bool,
    pub timestamp: u64,
}

#[derive(Clone)]
#[contracttype]
pub enum KycDataKey {
    Config,
    Whitelist(Address),
    TrustedIssuer(Address),
    IssuerKey(Address),
    RevokedProof(BytesN<64>),
    CheckCount(Address),
}

#[contract]
pub struct MockKycOracleContract;

// Wasm builds export one contract each (`--features mock-kyc`) because the
// contracts in this crate share entry-point names; native builds export all.
#[cfg_attr(any(not(target_family = "wasm"), feature = "mock-kyc"), contractimpl)]
impl MockKycOracleContract {
    pub fn init_kyc(env: Env, admin: Address) {
        admin.require_auth();
        crate::storage::set_instance(&env, &Symbol::new(&env, "admin"), &admin);
    }

    pub fn set_status(env: Env, admin: Address, account: Address, status: u32) {
        admin.require_auth();
        let stored_admin: Address = env
            .storage()
            .instance()
            .get(&Symbol::new(&env, "admin"))
            .unwrap();
        if admin != stored_admin {
            panic!("unauthorized");
        }
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("kyc"),
            &account,
            &status,
        );
    }

    pub fn is_kyc(env: Env, account: Address) -> u32 {
        env.storage().persistent().get(&account).unwrap_or(0)
    }
}

pub fn check_kyc(
    env: &Env,
    config: &KycConfig,
    sender: &Address,
    recipient: &Address,
) -> Result<KycResult, KycError> {
    if config.use_oracle {
        check_via_oracle(env, &config.oracle_address, sender, recipient)
    } else {
        check_via_whitelist(env, sender, recipient)
    }
}

fn check_via_whitelist(
    env: &Env,
    sender: &Address,
    recipient: &Address,
) -> Result<KycResult, KycError> {
    let sender_key = KycDataKey::Whitelist(sender.clone());
    let recipient_key = KycDataKey::Whitelist(recipient.clone());

    let sender_record: Option<KycRecord> = env.storage().persistent().get(&sender_key);
    let recipient_record: Option<KycRecord> = env.storage().persistent().get(&recipient_key);

    let current_time = env.ledger().timestamp();

    let sender_verified = match sender_record {
        Some(ref record) => {
            record.status == KycStatus::Verified
                && (record.expiry == 0 || record.expiry > current_time)
        }
        None => false,
    };

    let recipient_verified = match recipient_record {
        Some(ref record) => {
            record.status == KycStatus::Verified
                && (record.expiry == 0 || record.expiry > current_time)
        }
        None => false,
    };

    Ok(KycResult {
        sender_verified,
        recipient_verified,
        timestamp: current_time,
    })
}

fn check_via_oracle(
    env: &Env,
    oracle_address: &Address,
    sender: &Address,
    recipient: &Address,
) -> Result<KycResult, KycError> {
    let func = Symbol::new(env, "is_kyc");
    let current_time = env.ledger().timestamp();

    let sender_args: Vec<Val> = Vec::from_array(env, [sender.into_val(env)]);
    let sender_status =
        match env.try_invoke_contract::<u32, InvokeError>(oracle_address, &func, sender_args) {
            Ok(Ok(status)) => status,
            _ => return Err(KycError::OracleUnavailable),
        };

    let recipient_args: Vec<Val> = Vec::from_array(env, [recipient.into_val(env)]);
    let recipient_status =
        match env.try_invoke_contract::<u32, InvokeError>(oracle_address, &func, recipient_args) {
            Ok(Ok(status)) => status,
            _ => return Err(KycError::OracleUnavailable),
        };

    Ok(KycResult {
        sender_verified: sender_status == 1,
        recipient_verified: recipient_status == 1,
        timestamp: current_time,
    })
}

pub fn verify_proof(
    env: &Env,
    _account: &Address,
    proof_signature: &BytesN<64>,
    trusted_issuer: &Address,
    _proof_validity_period: u64,
) -> Result<bool, KycError> {
    let issuer_key = KycDataKey::TrustedIssuer(trusted_issuer.clone());
    let is_trusted: bool = env.storage().persistent().get(&issuer_key).unwrap_or(false);
    if !is_trusted {
        return Err(KycError::InvalidIssuer);
    }

    let revoked_key = KycDataKey::RevokedProof(proof_signature.clone());
    let revoked: bool = env
        .storage()
        .persistent()
        .get(&revoked_key)
        .unwrap_or(false);
    if revoked {
        return Err(KycError::InvalidProof);
    }

    let all_zero = proof_signature.iter().all(|b| b == 0);
    if all_zero {
        return Err(KycError::InvalidProof);
    }

    if _proof_validity_period > 0 {
        let issued_at = proof_signature
            .iter()
            .take(8)
            .enumerate()
            .fold(0u64, |acc, (i, b)| acc | ((b as u64) << (8 * i)));

        if issued_at != 0 {
            let current_time = env.ledger().timestamp();
            let expires_at = issued_at
                .checked_add(_proof_validity_period)
                .ok_or(KycError::InvalidProof)?;
            if current_time > expires_at {
                return Err(KycError::ProofExpired);
            }
        }
    }

    Ok(true)
}

pub fn revoke_proof(
    env: &Env,
    admin: &Address,
    proof_signature: &BytesN<64>,
) -> Result<(), KycError> {
    admin.require_auth();
    let config: Option<KycConfig> = env.storage().persistent().get(&KycDataKey::Config);
    let config = config.ok_or(KycError::NotConfigured)?;
    if *admin != config.admin {
        return Err(KycError::Unauthorized);
    }
    crate::storage::set_persistent_indexed(
        &env,
        soroban_sdk::symbol_short!("kyc"),
        &KycDataKey::RevokedProof(proof_signature.clone()),
        &true,
    );
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Ledger};

    #[test]
    fn test_mock_kyc_oracle() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, MockKycOracleContract);
        let client = MockKycOracleContractClient::new(&env, &contract_id);
        let admin = Address::generate(&env);
        let user = Address::generate(&env);

        client.init_kyc(&admin);
        client.set_status(&admin, &user, &1);

        let status = client.is_kyc(&user);
        assert_eq!(status, 1);
    }

    #[test]
    fn test_oracle_unknown_account() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, MockKycOracleContract);
        let client = MockKycOracleContractClient::new(&env, &contract_id);
        let admin = Address::generate(&env);
        let unknown = Address::generate(&env);

        client.init_kyc(&admin);

        let status = client.is_kyc(&unknown);
        assert_eq!(status, 0);
    }

    #[test]
    fn test_whitelist_verification() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let contract_id = env.register_contract(None, MockKycOracleContract);
        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);
        let issuer = Address::generate(&env);

        let sender_record = KycRecord {
            account: sender.clone(),
            status: KycStatus::Verified,
            verified_at: 500,
            issuer: issuer.clone(),
            expiry: 0,
        };

        let recipient_record = KycRecord {
            account: recipient.clone(),
            status: KycStatus::Verified,
            verified_at: 600,
            issuer: issuer.clone(),
            expiry: 0,
        };

        let oracle_addr = Address::generate(&env);
        let config = KycConfig {
            admin: Address::generate(&env),
            oracle_address: oracle_addr,
            use_oracle: false,
            proof_validity_period: 86400,
            last_check_ledger: 0,
        };

        env.as_contract(&contract_id, || {
            crate::storage::set_persistent_indexed(
                &env,
                soroban_sdk::symbol_short!("kyc"),
                &KycDataKey::Whitelist(sender.clone()),
                &sender_record,
            );
            crate::storage::set_persistent_indexed(
                &env,
                soroban_sdk::symbol_short!("kyc"),
                &KycDataKey::Whitelist(recipient.clone()),
                &recipient_record,
            );

            let result = check_kyc(&env, &config, &sender, &recipient).unwrap();
            assert!(result.sender_verified);
            assert!(result.recipient_verified);
        });
    }

    #[test]
    fn test_whitelist_unverified_sender() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let contract_id = env.register_contract(None, MockKycOracleContract);
        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);
        let issuer = Address::generate(&env);

        let recipient_record = KycRecord {
            account: recipient.clone(),
            status: KycStatus::Verified,
            verified_at: 600,
            issuer: issuer.clone(),
            expiry: 0,
        };

        let oracle_addr = Address::generate(&env);
        let config = KycConfig {
            admin: Address::generate(&env),
            oracle_address: oracle_addr,
            use_oracle: false,
            proof_validity_period: 86400,
            last_check_ledger: 0,
        };

        env.as_contract(&contract_id, || {
            crate::storage::set_persistent_indexed(
                &env,
                soroban_sdk::symbol_short!("kyc"),
                &KycDataKey::Whitelist(recipient.clone()),
                &recipient_record,
            );

            let result = check_kyc(&env, &config, &sender, &recipient).unwrap();
            assert!(!result.sender_verified);
            assert!(result.recipient_verified);
        });
    }

    #[test]
    fn test_whitelist_expired_record() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 5000;
        });

        let contract_id = env.register_contract(None, MockKycOracleContract);
        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);
        let issuer = Address::generate(&env);

        let sender_record = KycRecord {
            account: sender.clone(),
            status: KycStatus::Verified,
            verified_at: 500,
            issuer: issuer.clone(),
            expiry: 3000,
        };

        let recipient_record = KycRecord {
            account: recipient.clone(),
            status: KycStatus::Verified,
            verified_at: 600,
            issuer: issuer.clone(),
            expiry: 0,
        };

        let oracle_addr = Address::generate(&env);
        let config = KycConfig {
            admin: Address::generate(&env),
            oracle_address: oracle_addr,
            use_oracle: false,
            proof_validity_period: 86400,
            last_check_ledger: 0,
        };

        env.as_contract(&contract_id, || {
            crate::storage::set_persistent_indexed(
                &env,
                soroban_sdk::symbol_short!("kyc"),
                &KycDataKey::Whitelist(sender.clone()),
                &sender_record,
            );
            crate::storage::set_persistent_indexed(
                &env,
                soroban_sdk::symbol_short!("kyc"),
                &KycDataKey::Whitelist(recipient.clone()),
                &recipient_record,
            );

            let result = check_kyc(&env, &config, &sender, &recipient).unwrap();
            assert!(!result.sender_verified);
            assert!(result.recipient_verified);
        });
    }

    #[test]
    fn test_oracle_kyc_check() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let oracle_id = env.register_contract(None, MockKycOracleContract);
        let oracle_client = MockKycOracleContractClient::new(&env, &oracle_id);
        let admin = Address::generate(&env);
        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);

        oracle_client.init_kyc(&admin);
        oracle_client.set_status(&admin, &sender, &1);
        oracle_client.set_status(&admin, &recipient, &1);

        let config = KycConfig {
            admin: admin.clone(),
            oracle_address: oracle_id,
            use_oracle: true,
            proof_validity_period: 86400,
            last_check_ledger: 0,
        };

        let result = check_kyc(&env, &config, &sender, &recipient).unwrap();
        assert!(result.sender_verified);
        assert!(result.recipient_verified);
    }

    #[test]
    fn test_oracle_kyc_sender_not_verified() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let oracle_id = env.register_contract(None, MockKycOracleContract);
        let oracle_client = MockKycOracleContractClient::new(&env, &oracle_id);
        let admin = Address::generate(&env);
        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);

        oracle_client.init_kyc(&admin);
        oracle_client.set_status(&admin, &recipient, &1);

        let config = KycConfig {
            admin: admin.clone(),
            oracle_address: oracle_id,
            use_oracle: true,
            proof_validity_period: 86400,
            last_check_ledger: 0,
        };

        let result = check_kyc(&env, &config, &sender, &recipient).unwrap();
        assert!(!result.sender_verified);
        assert!(result.recipient_verified);
    }

    #[test]
    fn test_oracle_unavailable() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let bogus_oracle = Address::generate(&env);
        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);

        let config = KycConfig {
            admin: Address::generate(&env),
            oracle_address: bogus_oracle,
            use_oracle: true,
            proof_validity_period: 86400,
            last_check_ledger: 0,
        };

        let result = check_kyc(&env, &config, &sender, &recipient);
        assert_eq!(result, Err(KycError::OracleUnavailable));
    }

    #[test]
    fn test_verify_proof_invalid_issuer() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, MockKycOracleContract);
        let account = Address::generate(&env);
        let untrusted_issuer = Address::generate(&env);
        let sig = BytesN::from_array(&env, &[1u8; 64]);

        env.as_contract(&contract_id, || {
            let result = verify_proof(&env, &account, &sig, &untrusted_issuer, 86400);
            assert_eq!(result, Err(KycError::InvalidIssuer));
        });
    }

    #[test]
    fn test_verify_proof_all_zeros() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, MockKycOracleContract);
        let account = Address::generate(&env);
        let issuer = Address::generate(&env);
        let sig = BytesN::from_array(&env, &[0u8; 64]);

        env.as_contract(&contract_id, || {
            crate::storage::set_persistent_indexed(
                &env,
                soroban_sdk::symbol_short!("kyc"),
                &KycDataKey::TrustedIssuer(issuer.clone()),
                &true,
            );

            let result = verify_proof(&env, &account, &sig, &issuer, 86400);
            assert_eq!(result, Err(KycError::InvalidProof));
        });
    }

    #[test]
    fn test_verify_proof_valid() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, MockKycOracleContract);
        let account = Address::generate(&env);
        let issuer = Address::generate(&env);
        let sig = BytesN::from_array(&env, &[1u8; 64]);

        env.as_contract(&contract_id, || {
            crate::storage::set_persistent_indexed(
                &env,
                soroban_sdk::symbol_short!("kyc"),
                &KycDataKey::TrustedIssuer(issuer.clone()),
                &true,
            );

            let result = verify_proof(&env, &account, &sig, &issuer, 86400);
            assert_eq!(result, Ok(true));
        });
    }

    #[test]
    fn test_suspended_account_whitelist() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let contract_id = env.register_contract(None, MockKycOracleContract);
        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);
        let issuer = Address::generate(&env);

        let sender_record = KycRecord {
            account: sender.clone(),
            status: KycStatus::Suspended,
            verified_at: 500,
            issuer: issuer.clone(),
            expiry: 0,
        };

        let recipient_record = KycRecord {
            account: recipient.clone(),
            status: KycStatus::Verified,
            verified_at: 600,
            issuer: issuer.clone(),
            expiry: 0,
        };

        let oracle_addr = Address::generate(&env);
        let config = KycConfig {
            admin: Address::generate(&env),
            oracle_address: oracle_addr,
            use_oracle: false,
            proof_validity_period: 86400,
            last_check_ledger: 0,
        };

        env.as_contract(&contract_id, || {
            crate::storage::set_persistent_indexed(
                &env,
                soroban_sdk::symbol_short!("kyc"),
                &KycDataKey::Whitelist(sender.clone()),
                &sender_record,
            );
            crate::storage::set_persistent_indexed(
                &env,
                soroban_sdk::symbol_short!("kyc"),
                &KycDataKey::Whitelist(recipient.clone()),
                &recipient_record,
            );

            let result = check_kyc(&env, &config, &sender, &recipient).unwrap();
            assert!(!result.sender_verified);
            assert!(result.recipient_verified);
        });
    }
}
