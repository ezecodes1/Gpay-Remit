use crate::admin_multisig;
use crate::aml::{self, AmlConfig, AmlScreeningResult, AmlStatus};
use crate::emergency_pause;
use crate::events::{self, AssetRef, EventData};
use crate::oracle::{self as oracle_mod, CachedRate, OracleConfig};
use crate::rate_limit::{self, FunctionType};
use crate::upgradeable;
use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, symbol_short, Address, BytesN, Env,
    String, Symbol,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum RemittanceError {
    /// Amount must be greater than zero.
    InvalidAmount = 1,
    /// The requested remittance/escrow record was not found.
    NotFound = 2,
    /// Operation is not valid for the current status.
    InvalidStatus = 3,
    /// Due date must not be in the past.
    DueDateInPast = 4,
    /// Expected an escrow mapping but none exists.
    MissingEscrow = 5,
    /// Invoice id does not exist.
    InvoiceNotFound = 6,
    /// Invoice status does not allow this operation.
    InvalidInvoiceStatus = 7,
    /// Caller is not authorized to perform this action.
    Unauthorized = 8,
    /// Oracle config has not been set.
    OracleNotConfigured = 9,
    /// Oracle response timed out or exceeded staleness.
    OracleTimeout = 10,
    /// Oracle returned an invalid rate.
    InvalidRate = 11,
    /// Asset is not supported.
    AssetNotSupported = 12,
    /// Oracle rate is stale.
    StaleRate = 13,
    /// Currency conversion failed.
    ConversionFailed = 14,
    /// Rate limit exceeded for this caller/function.
    RateLimitExceeded = 15,
    /// Contract has already been initialized.
    AlreadyInitialized = 16,
    /// AML screening flagged a high-risk result.
    AmlHighRisk = 17,
    /// AML oracle call failed.
    AmlOracleError = 18,
    /// AML configuration is missing.
    AmlNotConfigured = 19,
    /// AML flag record was not found.
    AmlFlagNotFound = 20,
    /// Batch size exceeds maximum allowed.
    BatchTooLarge = 21,
    /// Duplicate escrow id encountered.
    DuplicateEscrowId = 22,
    /// Contract is paused (upgradeable pause flag set).
    ContractPaused = 32,
    /// Metric type is invalid or unsupported.
    InvalidMetric = 33,
    /// Signer set is empty, too large, duplicated, or has an unreachable threshold (#536).
    InvalidSignerConfig = 34,
    /// The approvers do not meet the current M-of-N threshold (#536).
    QuorumNotMet = 35,
    /// No admin transfer is pending for this address (#532).
    NoPendingAdminTransfer = 36,
    /// The admin transfer timelock has not elapsed yet (#532).
    AdminTimelockNotElapsed = 37,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[contracttype]
pub enum InvoiceStatus {
    Unpaid,
    Paid,
    Overdue,
    Cancelled,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[contracttype]
pub enum MetricType {
    Volume,
    Fee,
    Success,
}

#[derive(Clone)]
#[contracttype]
pub struct Asset {
    pub code: String,
    pub issuer: Address,
}

#[derive(Clone)]
#[contracttype]
pub struct Invoice {
    pub invoice_id: u64,
    pub sender: Address,
    pub recipient: Address,
    pub amount: i128,
    pub asset: Asset,
    pub converted_amount: i128,
    pub fees: i128,
    pub total_due: i128,
    pub status: InvoiceStatus,
    /// All timestamps are UTC Unix seconds as returned by env.ledger().timestamp() (#201)
    pub created_at: u64,
    /// Due date in UTC Unix seconds - timezone metadata implicit (#201)
    pub due_date: u64,
    /// Payment timestamp in UTC Unix seconds (#201)
    pub paid_at: u64,
    pub description: String,
    pub escrow_id: u64,
    pub memo: String,
}

#[derive(Clone)]
#[contracttype]
pub struct RemittanceData {
    pub from: Address,
    pub to: Address,
    pub amount: i128,
    pub currency: Symbol,
    pub status: Symbol,
}

#[derive(Clone)]
#[contracttype]
pub struct EscrowRequest {
    pub recipient: Address,
    pub amount: i128,
    pub asset: Asset,
    pub expiration_timestamp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[contracttype]
pub struct FeeConfig {
    pub percentage: i128,
    pub min_fee: i128,
    pub max_fee: i128,
}

#[derive(Clone)]
#[contracttype]
pub struct EscrowData {
    pub sender: Address,
    pub recipient: Address,
    pub amount: i128,
    pub asset: Asset,
    pub expiration_timestamp: u64,
    pub status: Symbol,
}

#[derive(Clone)]
#[contracttype]
pub enum DataKey {
    InvoiceCounter,
    Invoice(u64),
    EscrowInvoice(u64),
    Admin,
    EscrowCounter,
    Escrow(u64),
    MetricDaily(MetricType, u64),
    MetricWeekly(MetricType, u64),
    MaxBatchSize,
    FeeConfig,
    /// Address that receives protocol fees collected on release.
    Treasury,
    /// Fee charged when escrow `id` was funded (so a later fee-rate change
    /// cannot make release over- or under-pay).
    EscrowFee(u64),
    /// Idempotency cache: maps key to result (remittance_id).
    IdempotencyResult(String),
    /// Expiration time for idempotency key.
    IdempotencyExpiry(String),
    /// Idempotency key expiration window (seconds).
    IdempotencyTTL,
}

#[derive(Clone)]
#[contracttype]
pub enum HubOracleKey {
    OracleConfig,
    CachedRate(String, String),
}

#[derive(Clone, Copy)]
#[contracttype]
pub enum AmlKey {
    Config,
    Flag(u64),
}

/// # Authorization model (#365)
///
/// The hub has a single privileged role: the **admin**, whose address is
/// written to `DataKey::Admin` exactly once by [`RemittanceHubContract::init_hub`]
/// (which itself requires the admin's signature and rejects re-initialization).
///
/// Every admin-only entry point enforces two independent checks:
///
/// 1. **Signature** – `caller.require_auth()` proves the transaction was signed
///    by the address passed as `caller`, so nobody can impersonate the admin.
/// 2. **Identity** – the authenticated `caller` is compared with the admin
///    address stored in contract storage. A validly signed call from any other
///    address is rejected with `Unauthorized`.
///
/// Both checks live in [`RemittanceHubContract::require_admin`] (and
/// [`RemittanceHubContract::check_upgrade_admin`] for the upgrade lifecycle,
/// where `require_auth()` is performed by the `upgradeable` module) and run
/// before any storage is read or written.
///
/// If the hub has not been initialized there is no admin, so every admin
/// function fails closed (it returns an error instead of panicking or
/// accepting the caller).
///
/// Admin-only functions:
///
/// | Function | Error on non-admin |
/// |---|---|
/// | `set_oracle`, `set_max_staleness`, `set_cached_rate` | `Unauthorized` (`OracleNotConfigured` if uninitialized) |
/// | `set_fee_config` | `Unauthorized` |
/// | `configure_aml`, `set_aml_threshold`, `set_aml_oracle`, `clear_aml_flag` | `Unauthorized` |
/// | `set_max_batch_size` | `Unauthorized` |
/// | `set_rate_limit_config`, `set_global_rate_limit_config`, `set_rate_limit_exemption` | `Unauthorized` |
/// | `reset_metric` | `Unauthorized` |
/// | `pause`, `unpause`, `upgrade`, `migrate` | `UpgradeError::Unauthorized` |
///
/// All other public functions are either read-only getters or user actions
/// authorized by the participating party (sender, recipient, etc.).
#[contract]
pub struct RemittanceHubContract;

// Wasm builds export one contract each (`--features hub`) because the
// contracts in this crate share entry-point names; native builds export all.
#[cfg_attr(any(not(target_family = "wasm"), feature = "hub"), contractimpl)]
impl RemittanceHubContract {
    /// Extend the TTL of every indexed persistent entry (keeper entrypoint).
    /// Admin-only; the keeper job calls this on a schedule.
    pub fn bump_all(env: Env, admin: Address) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &admin, RemittanceError::Unauthorized)?;
        crate::storage::bump_all(&env);
        Ok(())
    }

    /// Enforce that `caller` signed the invocation **and** is the stored admin.
    ///
    /// `not_initialized` is returned when no admin has been stored yet (the
    /// hub was never initialized); a mismatching caller always yields
    /// `RemittanceError::Unauthorized`.
    fn require_admin(
        env: &Env,
        caller: &Address,
        not_initialized: RemittanceError,
    ) -> Result<(), RemittanceError> {
        caller.require_auth();
        let stored_admin: Address = env
            .storage()
            .persistent()
            .get(&DataKey::Admin)
            .ok_or(not_initialized)?;
        if *caller != stored_admin {
            return Err(RemittanceError::Unauthorized);
        }
        Ok(())
    }

    /// Admin identity check for the upgrade lifecycle (`pause`, `unpause`,
    /// `upgrade`, `migrate`). The signature check (`require_auth`) is
    /// performed by the corresponding `upgradeable` function. Fails closed
    /// with `Unauthorized` when the hub is not initialized instead of
    /// panicking.
    fn check_upgrade_admin(env: &Env, admin: &Address) -> Result<(), upgradeable::UpgradeError> {
        let stored_admin: Address = env
            .storage()
            .persistent()
            .get(&DataKey::Admin)
            .ok_or(upgradeable::UpgradeError::Unauthorized)?;
        if *admin != stored_admin {
            return Err(upgradeable::UpgradeError::Unauthorized);
        }
        Ok(())
    }

    pub fn init_hub(
        env: Env,
        admin: Address,
        primary_oracle: Address,
        secondary_oracle: Address,
        max_staleness: u64,
    ) -> Result<(), RemittanceError> {
        admin.require_auth();

        if env.storage().persistent().has(&DataKey::Admin) {
            return Err(RemittanceError::AlreadyInitialized);
        }

        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::Admin,
            &admin,
        );
        admin_multisig::init(&env, &admin);

        let config = OracleConfig {
            primary_oracle,
            secondary_oracle,
            admin: admin.clone(),
            max_staleness,
            rate_limit_interval: 5,
            last_query_ledger: 0,
        };
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &HubOracleKey::OracleConfig,
            &config,
        );
        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("hub_init"),
            0,
            &admin,
            0,
            symbol_short!("na"),
            EventData::AdminAction(symbol_short!("hub_init")),
        );

        Ok(())
    }

    pub fn set_oracle(
        env: Env,
        caller: Address,
        primary_oracle: Address,
        secondary_oracle: Address,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &caller, RemittanceError::OracleNotConfigured)?;

        let mut config: OracleConfig = env
            .storage()
            .persistent()
            .get(&HubOracleKey::OracleConfig)
            .ok_or(RemittanceError::OracleNotConfigured)?;

        config.primary_oracle = primary_oracle.clone();
        config.secondary_oracle = secondary_oracle.clone();
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &HubOracleKey::OracleConfig,
            &config,
        );

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("orc_set"),
            0,
            &caller,
            0,
            symbol_short!("na"),
            EventData::PairAction(symbol_short!("orc_set"), primary_oracle, secondary_oracle),
        );

        Ok(())
    }

    pub fn set_max_staleness(
        env: Env,
        caller: Address,
        max_staleness: u64,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &caller, RemittanceError::OracleNotConfigured)?;

        let mut config: OracleConfig = env
            .storage()
            .persistent()
            .get(&HubOracleKey::OracleConfig)
            .ok_or(RemittanceError::OracleNotConfigured)?;

        config.max_staleness = max_staleness;
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &HubOracleKey::OracleConfig,
            &config,
        );

        Ok(())
    }

    pub fn set_cached_rate(
        env: Env,
        caller: Address,
        from_asset: String,
        to_asset: String,
        rate: i128,
        denominator: i128,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &caller, RemittanceError::OracleNotConfigured)?;
        if rate <= 0 || denominator <= 0 {
            return Err(RemittanceError::InvalidRate);
        }

        let cached = CachedRate {
            rate,
            denominator,
            // All timestamps are UTC Unix seconds as returned by env.ledger().timestamp() (#201)
            timestamp: env.ledger().timestamp(),
            from_asset: from_asset.clone(),
            to_asset: to_asset.clone(),
        };
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &HubOracleKey::CachedRate(from_asset, to_asset),
            &cached,
        );

        Ok(())
    }

    pub fn get_oracle_config(env: Env) -> Option<OracleConfig> {
        env.storage().persistent().get(&HubOracleKey::OracleConfig)
    }

    pub fn set_fee_config(
        env: Env,
        admin: Address,
        config: FeeConfig,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &admin, RemittanceError::Unauthorized)?;

        if config.percentage < 0
            || config.percentage > 10000
            || config.min_fee < 0
            || config.max_fee < config.min_fee
        {
            return Err(RemittanceError::InvalidAmount);
        }

        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::FeeConfig,
            &config,
        );

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("fee_cfg"),
            0,
            &admin,
            config.percentage,
            symbol_short!("na"),
            EventData::AdminAction(symbol_short!("fee_cfg")),
        );

        Ok(())
    }

    pub fn get_fee_config(env: Env) -> Option<FeeConfig> {
        env.storage().persistent().get(&DataKey::FeeConfig)
    }

    /// Set the treasury that receives fees on escrow release. Admin-only.
    pub fn set_treasury(
        env: Env,
        admin: Address,
        treasury: Address,
    ) -> Result<(), RemittanceError> {
        admin.require_auth();
        let stored_admin: Address = env
            .storage()
            .persistent()
            .get(&DataKey::Admin)
            .ok_or(RemittanceError::Unauthorized)?;
        if admin != stored_admin {
            return Err(RemittanceError::Unauthorized);
        }
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::Treasury,
            &treasury,
        );

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("treasury"),
            0,
            &admin,
            0,
            symbol_short!("na"),
            EventData::AddressAction(symbol_short!("treasury"), treasury),
        );
        Ok(())
    }

    // ── Admin governance: M-of-N signers and timelocked transfer (#532, #536) ──

    /// The current admin, the address single-admin functions compare against.
    pub fn get_admin(env: Env) -> Option<Address> {
        env.storage().persistent().get(&DataKey::Admin)
    }

    pub fn get_admin_signers(env: Env) -> soroban_sdk::Vec<Address> {
        admin_multisig::signers(&env)
    }

    pub fn get_admin_threshold(env: Env) -> u32 {
        admin_multisig::threshold(&env)
    }

    /// Replaces the signer set and threshold. `approvers` must meet the
    /// current threshold (#536).
    pub fn rotate_signers(
        env: Env,
        approvers: soroban_sdk::Vec<Address>,
        new_signers: soroban_sdk::Vec<Address>,
        new_threshold: u32,
    ) -> Result<(), RemittanceError> {
        admin_multisig::require_quorum(&env, &approvers, RemittanceError::QuorumNotMet)?;
        admin_multisig::set_config(
            &env,
            &new_signers,
            new_threshold,
            RemittanceError::InvalidSignerConfig,
        )?;
        admin_multisig::emit_governance(
            &env,
            symbol_short!("rotate"),
            &approvers.get(0).unwrap(),
            EventData::AdminAction(symbol_short!("rotate")),
        );
        Ok(())
    }

    /// Sets how long a proposed admin must wait before accepting. `approvers`
    /// must meet the current threshold.
    pub fn set_admin_timelock(
        env: Env,
        approvers: soroban_sdk::Vec<Address>,
        seconds: u64,
    ) -> Result<(), RemittanceError> {
        admin_multisig::require_quorum(&env, &approvers, RemittanceError::QuorumNotMet)?;
        admin_multisig::set_timelock(&env, seconds);
        admin_multisig::emit_governance(
            &env,
            symbol_short!("tlock"),
            &approvers.get(0).unwrap(),
            EventData::AdminAction(symbol_short!("tlock")),
        );
        Ok(())
    }

    /// Proposes `new_admin`, who may accept only after the admin timelock.
    /// Emits `AdminTransferProposed`. `approvers` must meet the threshold.
    pub fn propose_admin(
        env: Env,
        approvers: soroban_sdk::Vec<Address>,
        new_admin: Address,
    ) -> Result<(), RemittanceError> {
        admin_multisig::require_quorum(&env, &approvers, RemittanceError::QuorumNotMet)?;
        admin_multisig::propose(&env, &new_admin);
        admin_multisig::emit_governance(
            &env,
            admin_multisig::proposed_symbol(&env),
            &approvers.get(0).unwrap(),
            EventData::AddressAction(symbol_short!("adm_prop"), new_admin),
        );
        Ok(())
    }

    /// Cancels a pending admin transfer. `approvers` must meet the threshold.
    pub fn cancel_admin_transfer(
        env: Env,
        approvers: soroban_sdk::Vec<Address>,
    ) -> Result<(), RemittanceError> {
        admin_multisig::require_quorum(&env, &approvers, RemittanceError::QuorumNotMet)?;
        admin_multisig::clear_pending(&env);
        admin_multisig::emit_governance(
            &env,
            symbol_short!("adm_cncl"),
            &approvers.get(0).unwrap(),
            EventData::AdminAction(symbol_short!("adm_cncl")),
        );
        Ok(())
    }

    pub fn get_pending_admin(env: Env) -> Option<admin_multisig::PendingAdmin> {
        admin_multisig::pending(&env)
    }

    /// Completes an admin transfer. Only the pending admin can call it, and
    /// only once the timelock has elapsed (#532). The outgoing admin loses its
    /// signer seat to the new admin (#495).
    pub fn accept_admin(env: Env, new_admin: Address) -> Result<(), RemittanceError> {
        new_admin.require_auth();
        admin_multisig::check_accept(
            &env,
            &new_admin,
            RemittanceError::NoPendingAdminTransfer,
            RemittanceError::AdminTimelockNotElapsed,
        )?;
        let old_admin: Address = env
            .storage()
            .persistent()
            .get(&DataKey::Admin)
            .ok_or(RemittanceError::Unauthorized)?;
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::Admin,
            &new_admin,
        );
        admin_multisig::complete_transfer(&env, &old_admin, &new_admin);
        admin_multisig::emit_governance(
            &env,
            symbol_short!("adm_acc"),
            &new_admin,
            EventData::AddressAction(symbol_short!("adm_acc"), new_admin.clone()),
        );
        Ok(())
    }

    /// Configured fee treasury, if any (the admin is used when unset).
    pub fn get_treasury(env: Env) -> Option<Address> {
        env.storage().persistent().get(&DataKey::Treasury)
    }

    /// Quote the on-chain fee for `amount` using the current fee config.
    /// Matches the backend `FeeService` (basis points, clamped to min/max).
    pub fn get_fee(env: Env, amount: i128) -> i128 {
        Self::calculate_fee(&env, amount)
    }

    fn calculate_fee(env: &Env, amount: i128) -> i128 {
        let config: FeeConfig = env
            .storage()
            .persistent()
            .get(&DataKey::FeeConfig)
            .unwrap_or(FeeConfig {
                percentage: 250,
                min_fee: 0,
                max_fee: i128::MAX,
            });

        // floor(amount * pct / 10000) without intermediate overflow. On overflow
        // saturate (then clamp to max_fee) rather than returning 0, which would
        // let very large amounts bypass fees entirely.
        let mut fees = (amount / 10000)
            .checked_mul(config.percentage)
            .and_then(|hi| {
                (amount % 10000)
                    .checked_mul(config.percentage)
                    .map(|lo| lo / 10000)
                    .and_then(|lo| hi.checked_add(lo))
            })
            .unwrap_or(i128::MAX);

        if fees < config.min_fee {
            fees = config.min_fee;
        } else if fees > config.max_fee {
            fees = config.max_fee;
        }

        fees
    }

    pub fn configure_aml(
        env: Env,
        caller: Address,
        oracle_address: Address,
        risk_threshold: u32,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &caller, RemittanceError::Unauthorized)?;

        let config = AmlConfig {
            admin: caller.clone(),
            oracle_address,
            risk_threshold,
            enabled: true,
        };
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &AmlKey::Config,
            &config,
        );

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("aml_cfg"),
            0,
            &caller,
            0,
            symbol_short!("na"),
            EventData::AdminAction(symbol_short!("aml_cfg")),
        );

        Ok(())
    }

    pub fn set_aml_threshold(
        env: Env,
        caller: Address,
        risk_threshold: u32,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &caller, RemittanceError::Unauthorized)?;

        let mut config: AmlConfig = env
            .storage()
            .persistent()
            .get(&AmlKey::Config)
            .ok_or(RemittanceError::AmlNotConfigured)?;

        config.risk_threshold = risk_threshold;
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &AmlKey::Config,
            &config,
        );

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("aml_thr"),
            0,
            &caller,
            risk_threshold as i128,
            symbol_short!("na"),
            EventData::AdminAction(symbol_short!("aml_thr")),
        );

        Ok(())
    }

    pub fn set_aml_oracle(
        env: Env,
        caller: Address,
        oracle_address: Address,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &caller, RemittanceError::Unauthorized)?;

        let mut config: AmlConfig = env
            .storage()
            .persistent()
            .get(&AmlKey::Config)
            .ok_or(RemittanceError::AmlNotConfigured)?;

        config.oracle_address = oracle_address.clone();
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &AmlKey::Config,
            &config,
        );

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("aml_orc"),
            0,
            &caller,
            0,
            symbol_short!("na"),
            EventData::AddressAction(symbol_short!("aml_orc"), oracle_address),
        );

        Ok(())
    }

    pub fn get_aml_config(env: Env) -> Option<AmlConfig> {
        env.storage().persistent().get(&AmlKey::Config)
    }

    pub fn clear_aml_flag(
        env: Env,
        caller: Address,
        remittance_id: u64,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &caller, RemittanceError::Unauthorized)?;

        let mut flag: AmlScreeningResult = env
            .storage()
            .persistent()
            .get(&AmlKey::Flag(remittance_id))
            .ok_or(RemittanceError::AmlFlagNotFound)?;

        flag.status = AmlStatus::Cleared;
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &AmlKey::Flag(remittance_id),
            &flag,
        );

        let mut remittance: RemittanceData = env
            .storage()
            .persistent()
            .get(&remittance_id)
            .ok_or(RemittanceError::NotFound)?;

        remittance.status = symbol_short!("pending");
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &remittance_id,
            &remittance,
        );

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("aml_clr"),
            remittance_id,
            &caller,
            0,
            symbol_short!("na"),
            EventData::AdminAction(symbol_short!("aml_clr")),
        );

        Ok(())
    }

    pub fn get_aml_flag(env: Env, remittance_id: u64) -> Option<AmlScreeningResult> {
        env.storage().persistent().get(&AmlKey::Flag(remittance_id))
    }

    pub fn set_idempotency_ttl(
        env: Env,
        caller: Address,
        ttl_seconds: u64,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &caller, RemittanceError::Unauthorized)?;
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::IdempotencyTTL,
            &ttl_seconds,
        );
        Ok(())
    }

    pub fn get_idempotency_ttl(env: Env) -> u64 {
        env.storage()
            .persistent()
            .get(&DataKey::IdempotencyTTL)
            .unwrap_or(86400)
    }

    pub fn send_remittance_idempotent(
        env: Env,
        from: Address,
        to: Address,
        amount: i128,
        currency: Symbol,
        idempotency_key: String,
    ) -> Result<u64, RemittanceError> {
        if upgradeable::is_paused(&env) {
            return Err(RemittanceError::ContractPaused);
        }
        if emergency_pause::is_function_paused(&env, &Symbol::new(&env, "send_remittance")) {
            return Err(RemittanceError::ContractPaused);
        }
        from.require_auth();
        Self::enforce_rate_limit(&env, &from, FunctionType::Remittance)?;

        let now = env.ledger().timestamp();
        let ttl = Self::get_idempotency_ttl(env.clone());

        let expiry: Option<u64> = env
            .storage()
            .persistent()
            .get(&DataKey::IdempotencyExpiry(idempotency_key.clone()));

        if let Some(exp) = expiry {
            if now < exp {
                if let Some(result) = env
                    .storage()
                    .persistent()
                    .get::<_, u64>(&DataKey::IdempotencyResult(idempotency_key.clone()))
                {
                    return Ok(result);
                }
            } else {
                env.storage()
                    .persistent()
                    .remove(&DataKey::IdempotencyExpiry(idempotency_key.clone()));
                env.storage()
                    .persistent()
                    .remove(&DataKey::IdempotencyResult(idempotency_key.clone()));
            }
        }

        let result = Self::send_remittance(env.clone(), from, to, amount, currency)?;

        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::IdempotencyExpiry(idempotency_key.clone()),
            &(now + ttl),
        );
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::IdempotencyResult(idempotency_key),
            &result,
        );

        Ok(result)
    }

    pub fn send_remittance(
        env: Env,
        from: Address,
        to: Address,
        amount: i128,
        currency: Symbol,
    ) -> Result<u64, RemittanceError> {
        if upgradeable::is_paused(&env) {
            return Err(RemittanceError::ContractPaused);
        }
        if emergency_pause::is_function_paused(&env, &Symbol::new(&env, "send_remittance")) {
            return Err(RemittanceError::ContractPaused);
        }
        from.require_auth();
        Self::enforce_rate_limit(&env, &from, FunctionType::Remittance)?;

        if amount <= 0 {
            return Err(RemittanceError::InvalidAmount);
        }

        let remittance_id = env.ledger().sequence() as u64;

        // AML screening — gate remittance status on risk score
        let status = if let Some(config) = env
            .storage()
            .persistent()
            .get::<AmlKey, AmlConfig>(&AmlKey::Config)
        {
            match aml::screen_transaction(&env, &config, &from, &to, amount) {
                Ok(result) => {
                    if result.status == AmlStatus::Flagged {
                        crate::storage::set_persistent_indexed(
                            &env,
                            soroban_sdk::symbol_short!("hub"),
                            &AmlKey::Flag(remittance_id),
                            &result,
                        );
                        symbol_short!("flagged")
                    } else {
                        symbol_short!("pending")
                    }
                }
                Err(_) => {
                    let review_result = AmlScreeningResult {
                        sender: from.clone(),
                        recipient: to.clone(),
                        amount,
                        risk_score: 0,
                        status: AmlStatus::Reviewing,
                        // All timestamps are UTC Unix seconds as returned by env.ledger().timestamp() (#201)
                        timestamp: env.ledger().timestamp(),
                    };
                    crate::storage::set_persistent_indexed(
                        &env,
                        soroban_sdk::symbol_short!("hub"),
                        &AmlKey::Flag(remittance_id),
                        &review_result,
                    );
                    symbol_short!("review")
                }
            }
        } else {
            symbol_short!("pending")
        };

        let remittance = RemittanceData {
            from: from.clone(),
            to,
            amount,
            currency,
            status,
        };

        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &remittance_id,
            &remittance,
        );

        Ok(remittance_id)
    }

    pub fn convert_currency(
        env: Env,
        amount: i128,
        from_asset: String,
        to_asset: String,
    ) -> Result<oracle_mod::ConversionResult, RemittanceError> {
        if amount <= 0 {
            return Err(RemittanceError::InvalidAmount);
        }

        let config: OracleConfig = env
            .storage()
            .persistent()
            .get(&HubOracleKey::OracleConfig)
            .ok_or(RemittanceError::OracleNotConfigured)?;

        let cached: Option<CachedRate> = env.storage().persistent().get(&HubOracleKey::CachedRate(
            from_asset.clone(),
            to_asset.clone(),
        ));

        let result = oracle_mod::get_conversion_rate(
            &env,
            &config.primary_oracle,
            &from_asset,
            &to_asset,
            amount,
            config.max_staleness,
            cached.clone(),
        );

        match result {
            Ok(conversion) => {
                let new_cache = CachedRate {
                    rate: conversion.rate,
                    denominator: conversion.denominator,
                    timestamp: conversion.timestamp,
                    from_asset: from_asset.clone(),
                    to_asset: to_asset.clone(),
                };
                crate::storage::set_persistent_indexed(
                    &env,
                    soroban_sdk::symbol_short!("hub"),
                    &HubOracleKey::CachedRate(from_asset, to_asset),
                    &new_cache,
                );
                Ok(conversion)
            }
            Err(_) => {
                let secondary_result = oracle_mod::get_conversion_rate(
                    &env,
                    &config.secondary_oracle,
                    &from_asset,
                    &to_asset,
                    amount,
                    config.max_staleness,
                    cached,
                );
                match secondary_result {
                    Ok(conversion) => {
                        let new_cache = CachedRate {
                            rate: conversion.rate,
                            denominator: conversion.denominator,
                            timestamp: conversion.timestamp,
                            from_asset: from_asset.clone(),
                            to_asset: to_asset.clone(),
                        };
                        crate::storage::set_persistent_indexed(
                            &env,
                            soroban_sdk::symbol_short!("hub"),
                            &HubOracleKey::CachedRate(from_asset, to_asset),
                            &new_cache,
                        );
                        Ok(conversion)
                    }
                    Err(_) => Err(RemittanceError::ConversionFailed),
                }
            }
        }
    }

    pub fn complete_remittance(
        env: Env,
        remittance_id: u64,
        caller: Address,
    ) -> Result<(), RemittanceError> {
        caller.require_auth();

        let mut remittance: RemittanceData = env
            .storage()
            .persistent()
            .get(&remittance_id)
            .ok_or(RemittanceError::NotFound)?;

        if remittance.status == symbol_short!("flagged")
            || remittance.status == symbol_short!("review")
        {
            return Err(RemittanceError::AmlHighRisk);
        }

        if remittance.status != symbol_short!("pending") {
            return Err(RemittanceError::InvalidStatus);
        }

        remittance.status = symbol_short!("complete");
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &remittance_id,
            &remittance,
        );

        Self::track_metric(&env, MetricType::Success, 1);

        Ok(())
    }

    pub fn get_remittance(env: Env, remittance_id: u64) -> Option<RemittanceData> {
        env.storage().persistent().get(&remittance_id)
    }

    pub fn generate_invoice(
        env: Env,
        sender: Address,
        recipient: Address,
        amount: i128,
        asset: Asset,
        due_date: u64,
        description: String,
        escrow_id: u64,
        memo: String,
    ) -> Result<u64, RemittanceError> {
        if upgradeable::is_paused(&env) {
            return Err(RemittanceError::ContractPaused);
        }
        sender.require_auth();
        Self::enforce_rate_limit(&env, &sender, FunctionType::Invoice)?;

        if amount <= 0 {
            return Err(RemittanceError::InvalidAmount);
        }

        let current_time = env.ledger().timestamp();
        // All timestamp comparisons use UTC Unix seconds as returned by env.ledger().timestamp() (#201)
        if due_date <= current_time {
            return Err(RemittanceError::DueDateInPast);
        }

        let mut counter: u64 = env
            .storage()
            .persistent()
            .get(&DataKey::InvoiceCounter)
            .unwrap_or(0);
        counter = counter.checked_add(1).unwrap_or(counter);

        let converted_amount = Self::convert_with_oracle(&env, amount, &asset.code);

        let fees = Self::calculate_fee(&env, amount);

        let total_due = amount.checked_add(fees).unwrap_or(amount);

        let invoice = Invoice {
            invoice_id: counter,
            sender: sender.clone(),
            recipient,
            amount,
            asset,
            converted_amount,
            fees,
            total_due,
            status: InvoiceStatus::Unpaid,
            created_at: current_time,
            due_date,
            paid_at: 0,
            description,
            escrow_id,
            memo,
        };

        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::Invoice(counter),
            &invoice,
        );
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::InvoiceCounter,
            &counter,
        );

        if escrow_id > 0 {
            crate::storage::set_persistent_indexed(
                &env,
                soroban_sdk::symbol_short!("hub"),
                &DataKey::EscrowInvoice(escrow_id),
                &counter,
            );
        }

        Self::track_metric(&env, MetricType::Volume, amount);
        Self::track_metric(&env, MetricType::Fee, fees);

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("inv_gen"),
            counter,
            &invoice.sender,
            total_due,
            symbol_short!("unpaid"),
            EventData::InvoiceCreated(
                counter,
                escrow_id,
                invoice.sender.clone(),
                invoice.recipient.clone(),
                AssetRef {
                    code: invoice.asset.code.clone(),
                    issuer: invoice.asset.issuer.clone(),
                },
                amount,
            ),
        );

        Ok(counter)
    }

    pub fn get_invoice(env: Env, invoice_id: u64) -> Option<Invoice> {
        env.storage()
            .persistent()
            .get(&DataKey::Invoice(invoice_id))
    }

    pub fn get_invoice_by_escrow(env: Env, escrow_id: u64) -> Option<u64> {
        env.storage()
            .persistent()
            .get(&DataKey::EscrowInvoice(escrow_id))
    }

    pub fn mark_invoice_paid(
        env: Env,
        invoice_id: u64,
        caller: Address,
    ) -> Result<(), RemittanceError> {
        if upgradeable::is_paused(&env) {
            return Err(RemittanceError::ContractPaused);
        }
        caller.require_auth();
        Self::enforce_rate_limit(&env, &caller, FunctionType::Invoice)?;

        let mut invoice: Invoice = env
            .storage()
            .persistent()
            .get(&DataKey::Invoice(invoice_id))
            .ok_or(RemittanceError::InvoiceNotFound)?;

        if invoice.status == InvoiceStatus::Paid {
            return Err(RemittanceError::InvalidInvoiceStatus);
        }

        if caller != invoice.sender && caller != invoice.recipient {
            return Err(RemittanceError::Unauthorized);
        }

        invoice.status = InvoiceStatus::Paid;
        // All timestamps are UTC Unix seconds as returned by env.ledger().timestamp() (#201)
        invoice.paid_at = env.ledger().timestamp();

        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::Invoice(invoice_id),
            &invoice,
        );

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("inv_paid"),
            invoice_id,
            &caller,
            invoice.total_due,
            symbol_short!("paid"),
            EventData::InvoicePaid(invoice_id, invoice.escrow_id, invoice.total_due),
        );

        Self::track_metric(&env, MetricType::Success, 1);

        Ok(())
    }

    pub fn mark_invoice_overdue(env: Env, invoice_id: u64) -> Result<(), RemittanceError> {
        let mut invoice: Invoice = env
            .storage()
            .persistent()
            .get(&DataKey::Invoice(invoice_id))
            .ok_or(RemittanceError::InvoiceNotFound)?;

        let current_time = env.ledger().timestamp();

        // All timestamp comparisons use UTC Unix seconds as returned by env.ledger().timestamp() (#201)
        if current_time <= invoice.due_date {
            return Err(RemittanceError::InvalidInvoiceStatus);
        }

        if invoice.status == InvoiceStatus::Paid {
            return Err(RemittanceError::InvalidInvoiceStatus);
        }

        invoice.status = InvoiceStatus::Overdue;

        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::Invoice(invoice_id),
            &invoice,
        );

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("inv_over"),
            invoice_id,
            &env.current_contract_address(),
            0,
            symbol_short!("overdue"),
            EventData::InvoiceOverdue(invoice_id),
        );

        Ok(())
    }

    pub fn cancel_invoice(
        env: Env,
        invoice_id: u64,
        caller: Address,
    ) -> Result<(), RemittanceError> {
        caller.require_auth();

        let mut invoice: Invoice = env
            .storage()
            .persistent()
            .get(&DataKey::Invoice(invoice_id))
            .ok_or(RemittanceError::InvoiceNotFound)?;

        if caller != invoice.sender {
            return Err(RemittanceError::Unauthorized);
        }

        if invoice.status == InvoiceStatus::Paid {
            return Err(RemittanceError::InvalidInvoiceStatus);
        }

        invoice.status = InvoiceStatus::Cancelled;

        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::Invoice(invoice_id),
            &invoice,
        );

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("inv_canc"),
            invoice_id,
            &caller,
            0,
            symbol_short!("cancel"),
            EventData::InvoiceCancelled(invoice_id),
        );

        Ok(())
    }

    pub fn update_invoice_amount(
        env: Env,
        invoice_id: u64,
        caller: Address,
        new_amount: i128,
    ) -> Result<(), RemittanceError> {
        caller.require_auth();

        if new_amount <= 0 {
            return Err(RemittanceError::InvalidAmount);
        }

        let mut invoice: Invoice = env
            .storage()
            .persistent()
            .get(&DataKey::Invoice(invoice_id))
            .ok_or(RemittanceError::InvoiceNotFound)?;

        if caller != invoice.sender {
            return Err(RemittanceError::Unauthorized);
        }

        if invoice.status != InvoiceStatus::Unpaid {
            return Err(RemittanceError::InvalidInvoiceStatus);
        }

        let fees = Self::calculate_fee(&env, new_amount);

        let _old_amount = invoice.amount;
        invoice.amount = new_amount;
        invoice.fees = fees;
        invoice.total_due = new_amount.checked_add(fees).unwrap_or(new_amount);

        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::Invoice(invoice_id),
            &invoice,
        );

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("inv_upd"),
            invoice_id,
            &caller,
            invoice.total_due,
            symbol_short!("unpaid"),
            EventData::InvoiceUpdated(invoice_id, new_amount, fees),
        );

        Ok(())
    }

    pub fn get_conversion_rate(
        env: Env,
        from_asset: String,
        to_asset: String,
        amount: i128,
    ) -> Result<oracle_mod::ConversionResult, RemittanceError> {
        Self::convert_currency(env, amount, from_asset, to_asset)
    }

    pub fn batch_create_escrows(
        env: Env,
        sender: Address,
        requests: soroban_sdk::Vec<EscrowRequest>,
    ) -> Result<soroban_sdk::Vec<u64>, RemittanceError> {
        sender.require_auth();
        Self::enforce_rate_limit(&env, &sender, FunctionType::Batch)?;

        let max_batch = Self::get_max_batch_size(env.clone());
        if requests.len() > max_batch {
            return Err(RemittanceError::BatchTooLarge);
        }

        let mut ids = soroban_sdk::Vec::new(&env);
        for request in requests.iter() {
            let id = Self::create_escrow_internal(&env, &sender, request)?;
            ids.push_back(id);
        }

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("batch_cre"),
            0,
            &sender,
            ids.len() as i128,
            symbol_short!("na"),
            EventData::AdminAction(symbol_short!("batch_cre")),
        );

        Ok(ids)
    }

    fn create_escrow_internal(
        env: &Env,
        sender: &Address,
        request: EscrowRequest,
    ) -> Result<u64, RemittanceError> {
        if request.amount <= 0 {
            return Err(RemittanceError::InvalidAmount);
        }

        let current_time = env.ledger().timestamp();
        // All timestamp comparisons use UTC Unix seconds as returned by env.ledger().timestamp() (#201)
        if request.expiration_timestamp <= current_time {
            return Err(RemittanceError::DueDateInPast);
        }

        let mut counter: u64 = env
            .storage()
            .persistent()
            .get(&DataKey::EscrowCounter)
            .unwrap_or(0);
        counter = counter
            .checked_add(1)
            .ok_or(RemittanceError::InvalidAmount)?;

        let escrow = EscrowData {
            sender: sender.clone(),
            recipient: request.recipient,
            amount: request.amount,
            asset: request.asset,
            expiration_timestamp: request.expiration_timestamp,
            status: symbol_short!("pending"),
        };

        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::Escrow(counter),
            &escrow,
        );
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::EscrowCounter,
            &counter,
        );

        Ok(counter)
    }

    pub fn batch_deposit(
        env: Env,
        sender: Address,
        escrow_ids: soroban_sdk::Vec<u64>,
        token_address: Address,
    ) -> Result<(), RemittanceError> {
        sender.require_auth();
        Self::enforce_rate_limit(&env, &sender, FunctionType::Batch)?;

        let max_batch = Self::get_max_batch_size(env.clone());
        if escrow_ids.len() > max_batch {
            return Err(RemittanceError::BatchTooLarge);
        }

        let mut total_amount: i128 = 0;
        let mut total_fees: i128 = 0;

        for id in escrow_ids.iter() {
            let mut escrow: EscrowData = env
                .storage()
                .persistent()
                .get(&DataKey::Escrow(id))
                .ok_or(RemittanceError::NotFound)?;

            if escrow.sender != sender {
                return Err(RemittanceError::Unauthorized);
            }
            if escrow.status != symbol_short!("pending") {
                return Err(RemittanceError::InvalidStatus);
            }

            let fees = Self::calculate_fee(&env, escrow.amount);

            total_amount = total_amount
                .checked_add(escrow.amount)
                .ok_or(RemittanceError::InvalidAmount)?;
            total_fees = total_fees
                .checked_add(fees)
                .ok_or(RemittanceError::InvalidAmount)?;

            escrow.status = symbol_short!("funded");
            crate::storage::set_persistent_indexed(
                &env,
                soroban_sdk::symbol_short!("hub"),
                &DataKey::Escrow(id),
                &escrow,
            );
            crate::storage::set_persistent_indexed(
                &env,
                soroban_sdk::symbol_short!("hub"),
                &DataKey::EscrowFee(id),
                &fees,
            );
        }

        let total_transfer = total_amount
            .checked_add(total_fees)
            .ok_or(RemittanceError::InvalidAmount)?;

        if total_transfer > 0 {
            let token_client = soroban_sdk::token::Client::new(&env, &token_address);
            token_client.transfer(&sender, &env.current_contract_address(), &total_transfer);
        }

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("batch_dep"),
            0,
            &sender,
            total_amount,
            symbol_short!("na"),
            EventData::AdminAction(symbol_short!("batch_dep")),
        );

        Self::track_metric(&env, MetricType::Volume, total_amount);
        Self::track_metric(&env, MetricType::Fee, total_fees);

        Ok(())
    }

    pub fn batch_release(
        env: Env,
        caller: Address,
        escrow_ids: soroban_sdk::Vec<u64>,
        token_address: Address,
    ) -> Result<(), RemittanceError> {
        caller.require_auth();
        Self::enforce_rate_limit(&env, &caller, FunctionType::Batch)?;

        let max_batch = Self::get_max_batch_size(env.clone());
        if escrow_ids.len() > max_batch {
            return Err(RemittanceError::BatchTooLarge);
        }

        let token_client = soroban_sdk::token::Client::new(&env, &token_address);
        let contract_address = env.current_contract_address();
        for id in escrow_ids.iter() {
            let mut escrow: EscrowData = env
                .storage()
                .persistent()
                .get(&DataKey::Escrow(id))
                .ok_or(RemittanceError::NotFound)?;

            if escrow.recipient != caller && escrow.sender != caller {
                return Err(RemittanceError::Unauthorized);
            }
            if escrow.status != symbol_short!("funded") {
                return Err(RemittanceError::InvalidStatus);
            }

            escrow.status = symbol_short!("release");
            crate::storage::set_persistent_indexed(
                &env,
                soroban_sdk::symbol_short!("hub"),
                &DataKey::Escrow(id),
                &escrow,
            );

            token_client.transfer(&contract_address, &escrow.recipient, &escrow.amount);

            // Forward the fee collected at deposit to the treasury (admin if unset).
            let fee: i128 = env
                .storage()
                .persistent()
                .get(&DataKey::EscrowFee(id))
                .unwrap_or(0);
            if fee > 0 {
                let treasury: Option<Address> = env
                    .storage()
                    .persistent()
                    .get(&DataKey::Treasury)
                    .or_else(|| env.storage().persistent().get(&DataKey::Admin));
                // With neither a treasury nor an admin (uninitialised hub) the
                // fee simply stays in the contract.
                if let Some(treasury) = treasury {
                    token_client.transfer(&contract_address, &treasury, &fee);
                    env.storage().persistent().remove(&DataKey::EscrowFee(id));
                }
            }
        }

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("batch_rel"),
            0,
            &caller,
            escrow_ids.len() as i128,
            symbol_short!("na"),
            EventData::AdminAction(symbol_short!("batch_rel")),
        );

        Self::track_metric(&env, MetricType::Success, escrow_ids.len() as i128);

        Ok(())
    }

    pub fn set_max_batch_size(
        env: Env,
        caller: Address,
        limit: u32,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &caller, RemittanceError::Unauthorized)?;
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &DataKey::MaxBatchSize,
            &limit,
        );
        Ok(())
    }

    pub fn get_max_batch_size(env: Env) -> u32 {
        env.storage()
            .persistent()
            .get(&DataKey::MaxBatchSize)
            .unwrap_or(10)
    }

    fn convert_with_oracle(env: &Env, amount: i128, asset_code: &String) -> i128 {
        let target = String::from_str(env, "USD");
        if asset_code == &target {
            return amount;
        }

        let config: Option<OracleConfig> =
            env.storage().persistent().get(&HubOracleKey::OracleConfig);

        match config {
            Some(cfg) => {
                let cached: Option<CachedRate> = env.storage().persistent().get(
                    &HubOracleKey::CachedRate(asset_code.clone(), target.clone()),
                );

                let result = oracle_mod::get_conversion_rate(
                    env,
                    &cfg.primary_oracle,
                    asset_code,
                    &target,
                    amount,
                    cfg.max_staleness,
                    cached.clone(),
                );
                match result {
                    Ok(conversion) => conversion.converted_amount,
                    Err(_) => {
                        let secondary_result = oracle_mod::get_conversion_rate(
                            env,
                            &cfg.secondary_oracle,
                            asset_code,
                            &target,
                            amount,
                            cfg.max_staleness,
                            cached,
                        );
                        match secondary_result {
                            Ok(conversion) => conversion.converted_amount,
                            Err(_) => amount,
                        }
                    }
                }
            }
            None => amount,
        }
    }

    fn enforce_rate_limit(
        env: &Env,
        caller: &Address,
        function_type: FunctionType,
    ) -> Result<(), RemittanceError> {
        let admin_opt: Option<Address> = env.storage().persistent().get(&DataKey::Admin);
        let admin = match admin_opt {
            Some(a) => a,
            None => return Ok(()), // No admin set yet, skip rate limiting
        };
        let allowed = rate_limit::check_rate_limit(env, caller, function_type, &admin);
        if allowed {
            Ok(())
        } else {
            Err(RemittanceError::RateLimitExceeded)
        }
    }

    // ── Rate Limit Configuration ─────────────────────────────────────

    pub fn set_rate_limit_config(
        env: Env,
        caller: Address,
        function_type: rate_limit::FunctionType,
        config: rate_limit::RateLimitConfig,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &caller, RemittanceError::Unauthorized)?;
        rate_limit::set_config(&env, function_type, config);
        Ok(())
    }

    pub fn get_rate_limit_config(
        env: Env,
        function_type: rate_limit::FunctionType,
    ) -> Option<rate_limit::RateLimitConfig> {
        rate_limit::get_config(&env, function_type)
    }

    pub fn set_function_rate_limit(
        env: Env,
        caller: Address,
        function_type: rate_limit::FunctionType,
        max_count: u32,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &caller, RemittanceError::Unauthorized)?;
        rate_limit::set_function_limit(&env, function_type, max_count);
        Ok(())
    }

    pub fn get_function_rate_limit(
        env: Env,
        function_type: rate_limit::FunctionType,
    ) -> Option<u32> {
        rate_limit::get_function_limit(&env, function_type)
    }

    pub fn get_storage_size(env: Env) -> u32 {
        crate::storage::get_storage_size(&env)
    }

    pub fn get_storage_threshold(env: Env) -> u32 {
        crate::storage::get_storage_threshold(&env)
    }

    pub fn set_storage_threshold(
        env: Env,
        caller: Address,
        threshold: u32,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &caller, RemittanceError::Unauthorized)?;
        crate::storage::set_storage_threshold(&env, threshold);
        Ok(())
    }

    /// Pause or resume one high-risk entrypoint without pausing read APIs.
    pub fn pause_function(
        env: Env,
        admin: Address,
        function_name: Symbol,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &admin, RemittanceError::Unauthorized)?;
        emergency_pause::pause_function(&env, &admin, function_name)
            .map_err(|_| RemittanceError::Unauthorized)
    }

    pub fn unpause_function(
        env: Env,
        admin: Address,
        function_name: Symbol,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &admin, RemittanceError::Unauthorized)?;
        emergency_pause::unpause_function(&env, &admin, function_name)
            .map_err(|_| RemittanceError::Unauthorized)
    }

    pub fn is_function_paused(env: Env, function_name: Symbol) -> bool {
        emergency_pause::is_function_paused(&env, &function_name)
    }

    pub fn set_global_rate_limit_config(
        env: Env,
        caller: Address,
        function_type: rate_limit::FunctionType,
        config: rate_limit::RateLimitConfig,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &caller, RemittanceError::Unauthorized)?;
        rate_limit::set_global_config(&env, function_type, config);
        Ok(())
    }

    pub fn get_global_rate_limit_config(
        env: Env,
        function_type: rate_limit::FunctionType,
    ) -> Option<rate_limit::RateLimitConfig> {
        rate_limit::get_global_config(&env, function_type)
    }

    pub fn set_rate_limit_exemption(
        env: Env,
        caller: Address,
        address: Address,
        exempt: bool,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &caller, RemittanceError::Unauthorized)?;
        rate_limit::set_exemption(&env, &address, exempt);
        Ok(())
    }

    pub fn is_rate_limit_exempt(env: Env, address: Address) -> bool {
        rate_limit::is_exempt(&env, &address)
    }

    // ── Upgradeable pattern ────────────────────────────────────────────

    /// Return the current contract version.
    pub fn version(env: Env) -> u32 {
        upgradeable::get_version(&env)
    }

    /// Return `true` if the contract is paused.
    pub fn is_paused(env: Env) -> bool {
        upgradeable::is_paused(&env)
    }

    /// Pause the contract. Admin-only.
    pub fn pause(env: Env, admin: Address) -> Result<(), upgradeable::UpgradeError> {
        Self::check_upgrade_admin(&env, &admin)?;
        upgradeable::pause(&env, &admin)
    }

    /// Unpause the contract. Admin-only.
    pub fn unpause(env: Env, admin: Address) -> Result<(), upgradeable::UpgradeError> {
        Self::check_upgrade_admin(&env, &admin)?;
        upgradeable::unpause(&env, &admin)
    }

    /// Upgrade the contract WASM. Admin-only.
    /// The contract is paused until `migrate` is called on the new code.
    pub fn upgrade(
        env: Env,
        admin: Address,
        new_wasm_hash: BytesN<32>,
    ) -> Result<(), upgradeable::UpgradeError> {
        Self::check_upgrade_admin(&env, &admin)?;
        upgradeable::upgrade(&env, &admin, new_wasm_hash)
    }

    /// Upgrade to an explicit `target_version`; must equal `version() + 1`.
    /// Admin-only.
    pub fn upgrade_to(
        env: Env,
        admin: Address,
        new_wasm_hash: BytesN<32>,
        target_version: u32,
    ) -> Result<(), upgradeable::UpgradeError> {
        let stored_admin: Address = env.storage().persistent().get(&DataKey::Admin).unwrap();
        if admin != stored_admin {
            return Err(upgradeable::UpgradeError::Unauthorized);
        }
        upgradeable::upgrade_to(&env, &admin, new_wasm_hash, target_version)
    }

    /// Abort a pending (not yet migrated) upgrade and restore the previous
    /// version. Admin-only.
    pub fn rollback(env: Env, admin: Address) -> Result<u32, upgradeable::UpgradeError> {
        let stored_admin: Address = env.storage().persistent().get(&DataKey::Admin).unwrap();
        if admin != stored_admin {
            return Err(upgradeable::UpgradeError::Unauthorized);
        }
        upgradeable::rollback(&env, &admin)
    }

    /// Version of the stored data layout (trails `version()` until `migrate`).
    pub fn migration_version(env: Env) -> u32 {
        upgradeable::get_migration_version(&env)
    }

    /// `true` if an upgrade is awaiting `migrate` or `rollback`.
    pub fn is_migration_pending(env: Env) -> bool {
        upgradeable::is_migration_pending(&env)
    }

    /// Finalize migration after an upgrade. Admin-only.
    /// Unpause the contract and return the new version number.
    pub fn migrate(env: Env, admin: Address) -> Result<u32, upgradeable::UpgradeError> {
        Self::check_upgrade_admin(&env, &admin)?;
        upgradeable::migrate(&env, &admin)
    }

    // ── Analytics ──────────────────────────────────────────────────

    pub fn get_metric(env: Env, metric_type: MetricType, timestamp: u64, is_weekly: bool) -> i128 {
        if is_weekly {
            let week = timestamp / (86400 * 7);
            env.storage()
                .persistent()
                .get(&DataKey::MetricWeekly(metric_type, week))
                .unwrap_or(0)
        } else {
            let day = timestamp / 86400;
            env.storage()
                .persistent()
                .get(&DataKey::MetricDaily(metric_type, day))
                .unwrap_or(0)
        }
    }

    pub fn reset_metric(
        env: Env,
        caller: Address,
        metric_type: MetricType,
        timestamp: u64,
        is_weekly: bool,
    ) -> Result<(), RemittanceError> {
        Self::require_admin(&env, &caller, RemittanceError::Unauthorized)?;

        if is_weekly {
            let week = timestamp / (86400 * 7);
            crate::storage::set_persistent_indexed(
                &env,
                soroban_sdk::symbol_short!("hub"),
                &DataKey::MetricWeekly(metric_type, week),
                &0i128,
            );
        } else {
            let day = timestamp / 86400;
            crate::storage::set_persistent_indexed(
                &env,
                soroban_sdk::symbol_short!("hub"),
                &DataKey::MetricDaily(metric_type, day),
                &0i128,
            );
        }

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("met_rst"),
            0,
            &caller,
            0,
            symbol_short!("na"),
            EventData::AdminAction(symbol_short!("met_rst")),
        );

        Ok(())
    }

    fn track_metric(env: &Env, metric_type: MetricType, value: i128) {
        if value == 0 {
            return;
        }

        // All timestamps are UTC Unix seconds as returned by env.ledger().timestamp() (#201)
        let now = env.ledger().timestamp();
        let day = now / 86400;
        let week = now / (86400 * 7);

        let daily_key = DataKey::MetricDaily(metric_type, day);
        let weekly_key = DataKey::MetricWeekly(metric_type, week);

        let daily_val: i128 = env.storage().persistent().get(&daily_key).unwrap_or(0);
        let weekly_val: i128 = env.storage().persistent().get(&weekly_key).unwrap_or(0);

        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &daily_key,
            &(daily_val + value),
        );
        crate::storage::set_persistent_indexed(
            &env,
            soroban_sdk::symbol_short!("hub"),
            &weekly_key,
            &(weekly_val + value),
        );

        events::emit(
            &env,
            symbol_short!("hub"),
            symbol_short!("met_upd"),
            0,
            &env.current_contract_address(),
            value,
            symbol_short!("na"),
            EventData::AdminAction(symbol_short!("met_upd")),
        );
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::aml::{MockAmlOracleContract, MockAmlOracleContractClient};
    use soroban_sdk::testutils::{Address as _, Ledger};

    #[test]
    fn test_send_remittance() {
        let env = Env::default();
        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let from = Address::generate(&env);
        let to = Address::generate(&env);

        env.mock_all_auths();
        let remittance_id = client.send_remittance(&from, &to, &5000, &symbol_short!("USD"));

        let remittance = client.get_remittance(&remittance_id);
        assert!(remittance.is_some());
    }

    #[test]
    fn test_generate_invoice() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);
        let issuer = Address::generate(&env);

        let asset = Asset {
            code: String::from_str(&env, "USDC"),
            issuer,
        };

        let invoice_id = client.generate_invoice(
            &sender,
            &recipient,
            &1000,
            &asset,
            &2000,
            &String::from_str(&env, "Payment for services"),
            &0,
            &String::from_str(&env, "Remittance memo"),
        );

        assert_eq!(invoice_id, 1);

        let invoice = client.get_invoice(&invoice_id);
        assert!(invoice.is_some());

        let invoice_data = invoice.unwrap();
        assert_eq!(invoice_data.amount, 1000);
        assert_eq!(invoice_data.status, InvoiceStatus::Unpaid);
        assert_eq!(invoice_data.sender, sender);
        assert_eq!(invoice_data.recipient, recipient);
    }

    #[test]
    fn test_mark_invoice_paid() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);
        let issuer = Address::generate(&env);

        let asset = Asset {
            code: String::from_str(&env, "USDC"),
            issuer,
        };

        let invoice_id = client.generate_invoice(
            &sender,
            &recipient,
            &1000,
            &asset,
            &2000,
            &String::from_str(&env, "Payment"),
            &0,
            &String::from_str(&env, "Memo"),
        );

        env.ledger().with_mut(|li| {
            li.timestamp = 1500;
        });

        client.mark_invoice_paid(&invoice_id, &sender);

        let invoice = client.get_invoice(&invoice_id).unwrap();
        assert_eq!(invoice.status, InvoiceStatus::Paid);
        assert_eq!(invoice.paid_at, 1500);
    }

    #[test]
    fn test_mark_invoice_overdue() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);
        let issuer = Address::generate(&env);

        let asset = Asset {
            code: String::from_str(&env, "USDC"),
            issuer,
        };

        let invoice_id = client.generate_invoice(
            &sender,
            &recipient,
            &1000,
            &asset,
            &2000,
            &String::from_str(&env, "Payment"),
            &0,
            &String::from_str(&env, "Memo"),
        );

        env.ledger().with_mut(|li| {
            li.timestamp = 2500;
        });

        client.mark_invoice_overdue(&invoice_id);

        let invoice = client.get_invoice(&invoice_id).unwrap();
        assert_eq!(invoice.status, InvoiceStatus::Overdue);
    }

    #[test]
    fn test_cancel_invoice() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);
        let issuer = Address::generate(&env);

        let asset = Asset {
            code: String::from_str(&env, "USDC"),
            issuer,
        };

        let invoice_id = client.generate_invoice(
            &sender,
            &recipient,
            &1000,
            &asset,
            &2000,
            &String::from_str(&env, "Payment"),
            &0,
            &String::from_str(&env, "Memo"),
        );

        client.cancel_invoice(&invoice_id, &sender);

        let invoice = client.get_invoice(&invoice_id).unwrap();
        assert_eq!(invoice.status, InvoiceStatus::Cancelled);
    }

    #[test]
    fn test_update_invoice_amount() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);
        let issuer = Address::generate(&env);

        let asset = Asset {
            code: String::from_str(&env, "USDC"),
            issuer,
        };

        let invoice_id = client.generate_invoice(
            &sender,
            &recipient,
            &1000,
            &asset,
            &2000,
            &String::from_str(&env, "Payment"),
            &0,
            &String::from_str(&env, "Memo"),
        );

        client.update_invoice_amount(&invoice_id, &sender, &1500);

        let invoice = client.get_invoice(&invoice_id).unwrap();
        assert_eq!(invoice.amount, 1500);
        let expected_fee = 1500 * 250 / 10000;
        assert_eq!(invoice.fees, expected_fee);
        assert_eq!(invoice.total_due, 1500 + expected_fee);
    }

    #[test]
    fn test_invoice_with_escrow_link() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);
        let issuer = Address::generate(&env);

        let asset = Asset {
            code: String::from_str(&env, "USDC"),
            issuer,
        };

        let escrow_id = 123;
        let invoice_id = client.generate_invoice(
            &sender,
            &recipient,
            &1000,
            &asset,
            &2000,
            &String::from_str(&env, "Payment"),
            &escrow_id,
            &String::from_str(&env, "Memo"),
        );

        let linked_invoice_id = client.get_invoice_by_escrow(&escrow_id);
        assert!(linked_invoice_id.is_some());
        assert_eq!(linked_invoice_id.unwrap(), invoice_id);
    }

    #[test]
    fn test_invoice_due_date_validation() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 2000;
        });

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);
        let issuer = Address::generate(&env);

        let asset = Asset {
            code: String::from_str(&env, "USDC"),
            issuer,
        };

        let result = client.try_generate_invoice(
            &sender,
            &recipient,
            &1000,
            &asset,
            &1500,
            &String::from_str(&env, "Payment"),
            &0,
            &String::from_str(&env, "Memo"),
        );

        assert_eq!(result, Err(Ok(RemittanceError::DueDateInPast)));
    }

    #[test]
    fn test_initialize_hub() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let primary_oracle = Address::generate(&env);
        let secondary_oracle = Address::generate(&env);

        client.init_hub(&admin, &primary_oracle, &secondary_oracle, &3600);

        let config = client.get_oracle_config();
        assert!(config.is_some());
        let cfg = config.unwrap();
        assert_eq!(cfg.admin, admin);
        assert_eq!(cfg.primary_oracle, primary_oracle);
        assert_eq!(cfg.secondary_oracle, secondary_oracle);
        assert_eq!(cfg.max_staleness, 3600);
    }

    #[test]
    fn test_initialize_double_init() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let oracle = Address::generate(&env);

        client.init_hub(&admin, &oracle, &oracle, &3600);

        let result = client.try_init_hub(&admin, &oracle, &oracle, &3600);
        assert_eq!(result, Err(Ok(RemittanceError::AlreadyInitialized)));
    }

    #[test]
    fn test_set_oracle_addresses() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let primary = Address::generate(&env);
        let secondary = Address::generate(&env);
        let new_primary = Address::generate(&env);
        let new_secondary = Address::generate(&env);

        client.init_hub(&admin, &primary, &secondary, &3600);
        client.set_oracle(&admin, &new_primary, &new_secondary);

        let config = client.get_oracle_config().unwrap();
        assert_eq!(config.primary_oracle, new_primary);
        assert_eq!(config.secondary_oracle, new_secondary);
    }

    #[test]
    fn test_set_oracle_unauthorized() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let oracle = Address::generate(&env);
        let other = Address::generate(&env);

        client.init_hub(&admin, &oracle, &oracle, &3600);

        let result = client.try_set_oracle(&other, &oracle, &oracle);
        assert_eq!(result, Err(Ok(RemittanceError::Unauthorized)));
    }

    #[test]
    fn test_set_cached_rate() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let oracle = Address::generate(&env);

        client.init_hub(&admin, &oracle, &oracle, &3600);

        let from = String::from_str(&env, "USDC");
        let to = String::from_str(&env, "EUR");

        client.set_cached_rate(&admin, &from, &to, &920000, &1000000);
    }

    #[test]
    fn test_set_cached_rate_invalid() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let oracle = Address::generate(&env);

        client.init_hub(&admin, &oracle, &oracle, &3600);

        let from = String::from_str(&env, "USDC");
        let to = String::from_str(&env, "EUR");

        let result = client.try_set_cached_rate(&admin, &from, &to, &0, &1000000);
        assert_eq!(result, Err(Ok(RemittanceError::InvalidRate)));

        let result = client.try_set_cached_rate(&admin, &from, &to, &920000, &-1);
        assert_eq!(result, Err(Ok(RemittanceError::InvalidRate)));
    }

    #[test]
    fn test_convert_currency_with_oracle() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let oracle_id = env.register_contract(None, crate::oracle::MockOracleContract);
        let oracle_client = crate::oracle::MockOracleContractClient::new(&env, &oracle_id);
        let oracle_admin = Address::generate(&env);
        oracle_client.init_oracle(&oracle_admin);

        let from = String::from_str(&env, "USDC");
        let to = String::from_str(&env, "EUR");
        oracle_client.set_rate(&oracle_admin, &from, &to, &920000, &1000000);

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        client.init_hub(&admin, &oracle_id, &oracle_id, &3600);

        let result = client.convert_currency(&1000, &from, &to);
        assert_eq!(result.converted_amount, 920);
        assert_eq!(result.rate, 920000);
        assert_eq!(result.denominator, 1000000);
    }

    #[test]
    fn test_convert_currency_same_asset() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let oracle_id = env.register_contract(None, crate::oracle::MockOracleContract);
        let oracle_client = crate::oracle::MockOracleContractClient::new(&env, &oracle_id);
        let oracle_admin = Address::generate(&env);
        oracle_client.init_oracle(&oracle_admin);

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        client.init_hub(&admin, &oracle_id, &oracle_id, &3600);

        let asset = String::from_str(&env, "USDC");
        let result = client.convert_currency(&5000, &asset, &asset);
        assert_eq!(result.converted_amount, 5000);
    }

    #[test]
    fn test_convert_currency_invalid_amount() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let oracle = Address::generate(&env);
        client.init_hub(&admin, &oracle, &oracle, &3600);

        let from = String::from_str(&env, "USDC");
        let to = String::from_str(&env, "EUR");

        let result = client.try_convert_currency(&0, &from, &to);
        assert_eq!(result, Err(Ok(RemittanceError::InvalidAmount)));
    }

    #[test]
    fn test_convert_currency_no_oracle_config() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let from = String::from_str(&env, "USDC");
        let to = String::from_str(&env, "EUR");

        let result = client.try_convert_currency(&1000, &from, &to);
        assert_eq!(result, Err(Ok(RemittanceError::OracleNotConfigured)));
    }

    #[test]
    fn test_convert_currency_fallback_to_secondary() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let bogus_primary = Address::generate(&env);

        let secondary_id = env.register_contract(None, crate::oracle::MockOracleContract);
        let secondary_client = crate::oracle::MockOracleContractClient::new(&env, &secondary_id);
        let oracle_admin = Address::generate(&env);
        secondary_client.init_oracle(&oracle_admin);

        let from = String::from_str(&env, "USDC");
        let to = String::from_str(&env, "EUR");
        secondary_client.set_rate(&oracle_admin, &from, &to, &910000, &1000000);

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        client.init_hub(&admin, &bogus_primary, &secondary_id, &3600);

        let cached = CachedRate {
            rate: 900000,
            denominator: 1000000,
            timestamp: 800,
            from_asset: from.clone(),
            to_asset: to.clone(),
        };
        client.set_cached_rate(&admin, &from, &to, &cached.rate, &cached.denominator);

        let result = client.convert_currency(&1000, &from, &to);
        assert_eq!(result.converted_amount, 900);
    }

    #[test]
    fn test_set_max_staleness() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let oracle = Address::generate(&env);

        client.init_hub(&admin, &oracle, &oracle, &3600);
        client.set_max_staleness(&admin, &7200);

        let config = client.get_oracle_config().unwrap();
        assert_eq!(config.max_staleness, 7200);
    }

    #[test]
    fn test_get_conversion_rate() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let oracle_id = env.register_contract(None, crate::oracle::MockOracleContract);
        let oracle_client = crate::oracle::MockOracleContractClient::new(&env, &oracle_id);
        let oracle_admin = Address::generate(&env);
        oracle_client.init_oracle(&oracle_admin);

        let from = String::from_str(&env, "USDC");
        let to = String::from_str(&env, "EUR");
        oracle_client.set_rate(&oracle_admin, &from, &to, &850000, &1000000);

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        client.init_hub(&admin, &oracle_id, &oracle_id, &3600);

        let result = client.get_conversion_rate(&from, &to, &10000);
        assert_eq!(result.converted_amount, 8500);
        assert_eq!(result.rate, 850000);
    }

    #[test]
    fn test_generate_invoice_with_oracle_conversion() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let oracle_id = env.register_contract(None, crate::oracle::MockOracleContract);
        let oracle_client = crate::oracle::MockOracleContractClient::new(&env, &oracle_id);
        let oracle_admin = Address::generate(&env);
        oracle_client.init_oracle(&oracle_admin);

        let from = String::from_str(&env, "EUR");
        let to = String::from_str(&env, "USD");
        oracle_client.set_rate(&oracle_admin, &from, &to, &1_080_000, &1_000_000);

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        client.init_hub(&admin, &oracle_id, &oracle_id, &3600);

        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);
        let issuer = Address::generate(&env);

        let asset = Asset {
            code: String::from_str(&env, "EUR"),
            issuer,
        };

        let invoice_id = client.generate_invoice(
            &sender,
            &recipient,
            &1000,
            &asset,
            &2000,
            &String::from_str(&env, "Cross-border payment"),
            &0,
            &String::from_str(&env, "Memo"),
        );

        let invoice = client.get_invoice(&invoice_id).unwrap();
        assert_eq!(invoice.amount, 1000);
        assert_eq!(invoice.converted_amount, 1080);
    }

    #[test]
    fn test_configure_aml() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let oracle_addr = Address::generate(&env);
        let primary = Address::generate(&env);
        let secondary = Address::generate(&env);

        client.init_hub(&admin, &primary, &secondary, &3600);
        client.configure_aml(&admin, &oracle_addr, &50);

        let config = client.get_aml_config();
        assert!(config.is_some());
        let cfg = config.unwrap();
        assert_eq!(cfg.admin, admin);
        assert_eq!(cfg.oracle_address, oracle_addr);
        assert_eq!(cfg.risk_threshold, 50);
        assert!(cfg.enabled);
    }

    #[test]
    fn test_configure_aml_unauthorized() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let other = Address::generate(&env);
        let oracle_addr = Address::generate(&env);
        let primary = Address::generate(&env);
        let secondary = Address::generate(&env);

        client.init_hub(&admin, &primary, &secondary, &3600);

        let result = client.try_configure_aml(&other, &oracle_addr, &60);
        assert_eq!(result, Err(Ok(RemittanceError::Unauthorized)));
    }

    #[test]
    fn test_set_aml_threshold() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let oracle_addr = Address::generate(&env);
        let primary = Address::generate(&env);
        let secondary = Address::generate(&env);

        client.init_hub(&admin, &primary, &secondary, &3600);
        client.configure_aml(&admin, &oracle_addr, &50);
        client.set_aml_threshold(&admin, &75);

        let config = client.get_aml_config().unwrap();
        assert_eq!(config.risk_threshold, 75);
    }

    #[test]
    fn test_set_aml_oracle() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let oracle_addr = Address::generate(&env);
        let new_oracle = Address::generate(&env);
        let primary = Address::generate(&env);
        let secondary = Address::generate(&env);

        client.init_hub(&admin, &primary, &secondary, &3600);
        client.configure_aml(&admin, &oracle_addr, &50);
        client.set_aml_oracle(&admin, &new_oracle);

        let config = client.get_aml_config().unwrap();
        assert_eq!(config.oracle_address, new_oracle);
    }

    #[test]
    fn test_send_remittance_no_aml_config() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let from = Address::generate(&env);
        let to = Address::generate(&env);

        let remittance_id = client.send_remittance(&from, &to, &5000, &symbol_short!("USD"));
        let remittance = client.get_remittance(&remittance_id).unwrap();
        assert_eq!(remittance.status, symbol_short!("pending"));
    }

    #[test]
    fn test_send_remittance_aml_clear() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let aml_oracle_id = env.register_contract(None, MockAmlOracleContract);
        let aml_oracle_client = MockAmlOracleContractClient::new(&env, &aml_oracle_id);
        let admin = Address::generate(&env);
        aml_oracle_client.initialize(&admin);

        let from = Address::generate(&env);
        let to = Address::generate(&env);
        aml_oracle_client.set_risk_score(&admin, &from, &20);

        let primary = Address::generate(&env);
        let secondary = Address::generate(&env);

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        client.init_hub(&admin, &primary, &secondary, &3600);
        client.configure_aml(&admin, &aml_oracle_id, &50);

        let remittance_id = client.send_remittance(&from, &to, &5000, &symbol_short!("USD"));
        let remittance = client.get_remittance(&remittance_id).unwrap();
        assert_eq!(remittance.status, symbol_short!("pending"));

        let flag = client.get_aml_flag(&remittance_id);
        assert!(flag.is_none());
    }

    #[test]
    fn test_send_remittance_aml_flagged() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let aml_oracle_id = env.register_contract(None, MockAmlOracleContract);
        let aml_oracle_client = MockAmlOracleContractClient::new(&env, &aml_oracle_id);
        let admin = Address::generate(&env);
        aml_oracle_client.initialize(&admin);

        let from = Address::generate(&env);
        let to = Address::generate(&env);
        aml_oracle_client.set_risk_score(&admin, &from, &80);

        let primary = Address::generate(&env);
        let secondary = Address::generate(&env);

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        client.init_hub(&admin, &primary, &secondary, &3600);
        client.configure_aml(&admin, &aml_oracle_id, &50);

        let remittance_id = client.send_remittance(&from, &to, &5000, &symbol_short!("USD"));
        let remittance = client.get_remittance(&remittance_id).unwrap();
        assert_eq!(remittance.status, symbol_short!("flagged"));

        let flag = client.get_aml_flag(&remittance_id);
        assert!(flag.is_some());
        let flag_data = flag.unwrap();
        assert_eq!(flag_data.risk_score, 80);
        assert_eq!(flag_data.status, AmlStatus::Flagged);
    }

    #[test]
    fn test_send_remittance_aml_oracle_failure() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let bogus_oracle = Address::generate(&env);
        let primary = Address::generate(&env);
        let secondary = Address::generate(&env);

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        client.init_hub(&admin, &primary, &secondary, &3600);
        client.configure_aml(&admin, &bogus_oracle, &50);

        let from = Address::generate(&env);
        let to = Address::generate(&env);

        let remittance_id = client.send_remittance(&from, &to, &5000, &symbol_short!("USD"));
        let remittance = client.get_remittance(&remittance_id).unwrap();
        assert_eq!(remittance.status, symbol_short!("review"));

        let flag = client.get_aml_flag(&remittance_id);
        assert!(flag.is_some());
        let flag_data = flag.unwrap();
        assert_eq!(flag_data.status, AmlStatus::Reviewing);
    }

    #[test]
    fn test_complete_remittance_flagged_blocked() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let aml_oracle_id = env.register_contract(None, MockAmlOracleContract);
        let aml_oracle_client = MockAmlOracleContractClient::new(&env, &aml_oracle_id);
        let admin = Address::generate(&env);
        aml_oracle_client.initialize(&admin);

        let from = Address::generate(&env);
        let to = Address::generate(&env);
        aml_oracle_client.set_risk_score(&admin, &from, &80);

        let primary = Address::generate(&env);
        let secondary = Address::generate(&env);

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        client.init_hub(&admin, &primary, &secondary, &3600);
        client.configure_aml(&admin, &aml_oracle_id, &50);

        let remittance_id = client.send_remittance(&from, &to, &5000, &symbol_short!("USD"));

        let result = client.try_complete_remittance(&remittance_id, &from);
        assert_eq!(result, Err(Ok(RemittanceError::AmlHighRisk)));
    }

    #[test]
    fn test_clear_aml_flag_and_complete() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let aml_oracle_id = env.register_contract(None, MockAmlOracleContract);
        let aml_oracle_client = MockAmlOracleContractClient::new(&env, &aml_oracle_id);
        let admin = Address::generate(&env);
        aml_oracle_client.initialize(&admin);

        let from = Address::generate(&env);
        let to = Address::generate(&env);
        aml_oracle_client.set_risk_score(&admin, &from, &80);

        let primary = Address::generate(&env);
        let secondary = Address::generate(&env);

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        client.init_hub(&admin, &primary, &secondary, &3600);
        client.configure_aml(&admin, &aml_oracle_id, &50);

        let remittance_id = client.send_remittance(&from, &to, &5000, &symbol_short!("USD"));

        let remittance = client.get_remittance(&remittance_id).unwrap();
        assert_eq!(remittance.status, symbol_short!("flagged"));

        client.clear_aml_flag(&admin, &remittance_id);

        let flag = client.get_aml_flag(&remittance_id).unwrap();
        assert_eq!(flag.status, AmlStatus::Cleared);

        let remittance = client.get_remittance(&remittance_id).unwrap();
        assert_eq!(remittance.status, symbol_short!("pending"));

        client.complete_remittance(&remittance_id, &from);

        let remittance = client.get_remittance(&remittance_id).unwrap();
        assert_eq!(remittance.status, symbol_short!("complete"));
    }

    #[test]
    fn test_clear_aml_flag_unauthorized() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let aml_oracle_id = env.register_contract(None, MockAmlOracleContract);
        let aml_oracle_client = MockAmlOracleContractClient::new(&env, &aml_oracle_id);
        let admin = Address::generate(&env);
        aml_oracle_client.initialize(&admin);

        let from = Address::generate(&env);
        let to = Address::generate(&env);
        aml_oracle_client.set_risk_score(&admin, &from, &80);

        let primary = Address::generate(&env);
        let secondary = Address::generate(&env);

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        client.init_hub(&admin, &primary, &secondary, &3600);
        client.configure_aml(&admin, &aml_oracle_id, &50);

        let remittance_id = client.send_remittance(&from, &to, &5000, &symbol_short!("USD"));

        let other = Address::generate(&env);
        let result = client.try_clear_aml_flag(&other, &remittance_id);
        assert_eq!(result, Err(Ok(RemittanceError::Unauthorized)));
    }

    #[test]
    fn test_clear_aml_flag_not_found() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let oracle = Address::generate(&env);
        let primary = Address::generate(&env);
        let secondary = Address::generate(&env);

        client.init_hub(&admin, &primary, &secondary, &3600);
        client.configure_aml(&admin, &oracle, &50);

        let result = client.try_clear_aml_flag(&admin, &999);
        assert_eq!(result, Err(Ok(RemittanceError::AmlFlagNotFound)));
    }

    #[test]
    fn test_complete_remittance_review_blocked() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let bogus_oracle = Address::generate(&env);
        let primary = Address::generate(&env);
        let secondary = Address::generate(&env);

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        client.init_hub(&admin, &primary, &secondary, &3600);
        client.configure_aml(&admin, &bogus_oracle, &50);

        let from = Address::generate(&env);
        let to = Address::generate(&env);

        let remittance_id = client.send_remittance(&from, &to, &5000, &symbol_short!("USD"));

        let result = client.try_complete_remittance(&remittance_id, &from);
        assert_eq!(result, Err(Ok(RemittanceError::AmlHighRisk)));
    }

    #[test]
    fn test_set_aml_threshold_unauthorized() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let oracle = Address::generate(&env);
        let other = Address::generate(&env);
        let primary = Address::generate(&env);
        let secondary = Address::generate(&env);

        client.init_hub(&admin, &primary, &secondary, &3600);
        client.configure_aml(&admin, &oracle, &50);

        let result = client.try_set_aml_threshold(&other, &75);
        assert_eq!(result, Err(Ok(RemittanceError::Unauthorized)));
    }

    #[test]
    fn test_set_aml_threshold_not_configured() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let primary = Address::generate(&env);
        let secondary = Address::generate(&env);

        client.init_hub(&admin, &primary, &secondary, &3600);

        let result = client.try_set_aml_threshold(&admin, &75);
        assert_eq!(result, Err(Ok(RemittanceError::AmlNotConfigured)));
    }

    #[test]
    fn test_batch_create_escrows_success() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let sender = Address::generate(&env);
        let recipient1 = Address::generate(&env);
        let recipient2 = Address::generate(&env);
        let issuer = Address::generate(&env);

        let asset = Asset {
            code: String::from_str(&env, "USDC"),
            issuer,
        };

        let req1 = EscrowRequest {
            recipient: recipient1,
            amount: 1000,
            asset: asset.clone(),
            expiration_timestamp: 2000,
        };
        let req2 = EscrowRequest {
            recipient: recipient2,
            amount: 2000,
            asset: asset.clone(),
            expiration_timestamp: 3000,
        };

        let mut requests = soroban_sdk::Vec::new(&env);
        requests.push_back(req1);
        requests.push_back(req2);

        let ids = client.batch_create_escrows(&sender, &requests);
        assert_eq!(ids.len(), 2);
    }

    #[test]
    fn test_batch_create_escrows_too_large() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);
        let asset = Asset {
            code: String::from_str(&env, "USDC"),
            issuer: Address::generate(&env),
        };

        let mut requests = soroban_sdk::Vec::new(&env);
        for _ in 0..11 {
            requests.push_back(EscrowRequest {
                recipient: recipient.clone(),
                amount: 100,
                asset: asset.clone(),
                expiration_timestamp: 2000,
            });
        }

        let result = client.try_batch_create_escrows(&sender, &requests);
        assert_eq!(result, Err(Ok(RemittanceError::BatchTooLarge)));
    }

    #[test]
    fn test_batch_deposit_and_release() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 1000;
        });

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let token_admin = Address::generate(&env);
        let token_id = env
            .register_stellar_asset_contract_v2(token_admin.clone())
            .address();
        let token_client = soroban_sdk::token::StellarAssetClient::new(&env, &token_id);

        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);
        let asset = Asset {
            code: String::from_str(&env, "USDC"),
            issuer: Address::generate(&env),
        };

        token_client.mint(&sender, &10000);

        let mut requests = soroban_sdk::Vec::new(&env);
        requests.push_back(EscrowRequest {
            recipient: recipient.clone(),
            amount: 1000,
            asset: asset.clone(),
            expiration_timestamp: 2000,
        });
        requests.push_back(EscrowRequest {
            recipient: recipient.clone(),
            amount: 2000,
            asset: asset.clone(),
            expiration_timestamp: 3000,
        });

        let ids = client.batch_create_escrows(&sender, &requests);

        client.batch_deposit(&sender, &ids, &token_id);

        let sender_balance = soroban_sdk::token::Client::new(&env, &token_id).balance(&sender);
        assert_eq!(sender_balance, 10000 - 3075);

        client.batch_release(&recipient, &ids, &token_id);

        let recipient_balance =
            soroban_sdk::token::Client::new(&env, &token_id).balance(&recipient);
        assert_eq!(recipient_balance, 3000);
    }

    #[test]
    fn test_metrics_tracking() {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|li| {
            li.timestamp = 86400 * 10; // Day 10
        });

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);

        let admin = Address::generate(&env);
        let oracle = Address::generate(&env);
        client.init_hub(&admin, &oracle, &oracle, &3600);

        let sender = Address::generate(&env);
        let recipient = Address::generate(&env);
        let asset = Asset {
            code: String::from_str(&env, "USDC"),
            issuer: Address::generate(&env),
        };

        // Track Volume and Fee via Invoice Generation
        client.generate_invoice(
            &sender,
            &recipient,
            &1000,
            &asset,
            &(env.ledger().timestamp() + 1000),
            &String::from_str(&env, "Test"),
            &0,
            &String::from_str(&env, "Memo"),
        );

        let volume = client.get_metric(&MetricType::Volume, &env.ledger().timestamp(), &false);
        let fee = client.get_metric(&MetricType::Fee, &env.ledger().timestamp(), &false);
        assert_eq!(volume, 1000);
        assert_eq!(fee, 1000 * 250 / 10000);

        // Track Success via Marking Invoice Paid
        client.mark_invoice_paid(&1, &sender);
        let success = client.get_metric(&MetricType::Success, &env.ledger().timestamp(), &false);
        assert_eq!(success, 1);

        // Verify Weekly Tracking
        let weekly_volume =
            client.get_metric(&MetricType::Volume, &env.ledger().timestamp(), &true);
        assert_eq!(weekly_volume, 1000);

        // Test Reset
        client.reset_metric(
            &admin,
            &MetricType::Volume,
            &env.ledger().timestamp(),
            &false,
        );
        let reset_volume =
            client.get_metric(&MetricType::Volume, &env.ledger().timestamp(), &false);
        assert_eq!(reset_volume, 0);

        let weekly_volume_after =
            client.get_metric(&MetricType::Volume, &env.ledger().timestamp(), &true);
        assert_eq!(weekly_volume_after, 1000);
    }

    #[test]
    fn test_fee_config() {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(&env, &contract_id);
        let admin = Address::generate(&env);
        client.init_hub(&admin, &admin, &admin, &300);

        let config = FeeConfig {
            percentage: 300,
            min_fee: 10,
            max_fee: 1000,
        };
        client.set_fee_config(&admin, &config);

        let stored_config = client.get_fee_config().unwrap();
        assert_eq!(stored_config.percentage, 300);
        assert_eq!(stored_config.min_fee, 10);
        assert_eq!(stored_config.max_fee, 1000);
    }
}

#[cfg(test)]
mod governance_tests {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Ledger};
    use soroban_sdk::vec;

    fn setup<'a>(env: &'a Env) -> (RemittanceHubContractClient<'a>, Address) {
        env.mock_all_auths();
        let contract_id = env.register_contract(None, RemittanceHubContract);
        let client = RemittanceHubContractClient::new(env, &contract_id);
        let admin = Address::generate(env);
        let primary = Address::generate(env);
        let secondary = Address::generate(env);
        client.init_hub(&admin, &primary, &secondary, &300);
        (client, admin)
    }

    #[test]
    fn rotate_signers_enforces_current_threshold() {
        let env = Env::default();
        let (client, admin) = setup(&env);
        let a = Address::generate(&env);
        let b = Address::generate(&env);

        assert_eq!(client.get_admin_threshold(), 1);
        client.rotate_signers(
            &vec![&env, admin.clone()],
            &vec![&env, a.clone(), b.clone()],
            &2,
        );
        assert_eq!(client.get_admin_threshold(), 2);
        assert_eq!(client.get_admin_signers().len(), 2);

        let short = client.try_rotate_signers(&vec![&env, a.clone()], &vec![&env, a.clone()], &1);
        assert_eq!(short, Err(Ok(RemittanceError::QuorumNotMet)));
    }

    #[test]
    fn rotate_signers_rejects_unreachable_threshold() {
        let env = Env::default();
        let (client, admin) = setup(&env);
        let a = Address::generate(&env);
        let result =
            client.try_rotate_signers(&vec![&env, admin.clone()], &vec![&env, a.clone()], &2);
        assert_eq!(result, Err(Ok(RemittanceError::InvalidSignerConfig)));
    }

    #[test]
    fn admin_transfer_waits_for_timelock() {
        let env = Env::default();
        let (client, admin) = setup(&env);
        let new_admin = Address::generate(&env);

        client.set_admin_timelock(&vec![&env, admin.clone()], &100);
        client.propose_admin(&vec![&env, admin.clone()], &new_admin);
        assert_eq!(
            client.try_accept_admin(&new_admin),
            Err(Ok(RemittanceError::AdminTimelockNotElapsed))
        );

        env.ledger().with_mut(|li| li.timestamp += 100);
        client.accept_admin(&new_admin);
        assert_eq!(client.get_admin(), Some(new_admin));
        assert_eq!(client.get_pending_admin(), None);
    }

    #[test]
    fn replaced_admin_loses_signer_seat() {
        let env = Env::default();
        let (client, admin) = setup(&env);
        let new_admin = Address::generate(&env);

        client.propose_admin(&vec![&env, admin.clone()], &new_admin);
        env.ledger()
            .with_mut(|li| li.timestamp += crate::admin_multisig::DEFAULT_ADMIN_TIMELOCK);
        client.accept_admin(&new_admin);

        assert_eq!(client.get_admin_signers(), vec![&env, new_admin.clone()]);
        assert_eq!(
            client.try_propose_admin(&vec![&env, admin.clone()], &admin),
            Err(Ok(RemittanceError::QuorumNotMet))
        );
        client.propose_admin(&vec![&env, new_admin], &admin);
    }

    #[test]
    fn transfer_keeps_other_signers_and_a_reachable_threshold() {
        let env = Env::default();
        let (client, admin) = setup(&env);
        let other = Address::generate(&env);
        let outsider = Address::generate(&env);
        client.rotate_signers(
            &vec![&env, admin.clone()],
            &vec![&env, admin.clone(), other.clone()],
            &2,
        );
        let approvers = vec![&env, admin.clone(), other.clone()];
        client.set_admin_timelock(&approvers, &0);

        // A new admin from outside the set takes over the old admin's seat.
        client.propose_admin(&approvers, &outsider);
        client.accept_admin(&outsider);
        assert_eq!(
            client.get_admin_signers(),
            vec![&env, outsider.clone(), other.clone()]
        );
        assert_eq!(client.get_admin_threshold(), 2);

        // A new admin who already signs leaves one seat, so 2-of-1 becomes 1-of-1.
        client.propose_admin(&vec![&env, outsider, other.clone()], &other);
        client.accept_admin(&other);
        assert_eq!(client.get_admin_signers(), vec![&env, other]);
        assert_eq!(client.get_admin_threshold(), 1);
    }

    #[test]
    fn propose_admin_emits_admin_transfer_proposed() {
        use soroban_sdk::{testutils::Events as _, Symbol, TryFromVal};
        let env = Env::default();
        let (client, admin) = setup(&env);
        client.propose_admin(&vec![&env, admin], &Address::generate(&env));

        let (contract, topics, _) = env.events().all().last().unwrap();
        assert_eq!(contract, client.address);
        let action = Symbol::try_from_val(&env, &topics.get(2).unwrap()).unwrap();
        assert_eq!(action, Symbol::new(&env, "AdminTransferProposed"));
    }

    #[test]
    fn cancelled_transfer_cannot_be_accepted() {
        let env = Env::default();
        let (client, admin) = setup(&env);
        let new_admin = Address::generate(&env);

        client.propose_admin(&vec![&env, admin.clone()], &new_admin);
        client.cancel_admin_transfer(&vec![&env, admin.clone()]);
        assert_eq!(
            client.try_accept_admin(&new_admin),
            Err(Ok(RemittanceError::NoPendingAdminTransfer))
        );
    }
}
