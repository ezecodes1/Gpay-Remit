//! Shared admin governance for the hub and escrow contracts.
//!
//! * **M-of-N signer set (#536).** The signer set and threshold are stored
//!   on-chain. Governance actions take an `approvers` list, and each approver
//!   must be a distinct current signer who authorizes the invocation. The
//!   threshold is the minimum number of valid approvers.
//! * **Timelocked admin transfer (#532).** `propose` records a pending admin
//!   that becomes acceptable only after the timelock elapses. The pending
//!   admin then calls `accept` to take over. The current admin can cancel
//!   the transfer before that.
//!
//! Each contract keeps its own copy of this state in its instance storage.
//! The functions are generic over the caller's error type, so each contract
//! reports failures in its own error enum.

use crate::events::{self, EventData};
use soroban_sdk::{contracttype, symbol_short, Address, Env, Symbol, Vec};

/// Upper bound on the signer set, so quorum checks stay cheap.
pub const MAX_SIGNERS: u32 = 20;

/// Default delay before a proposed admin can accept: one day.
pub const DEFAULT_ADMIN_TIMELOCK: u64 = 86_400;

#[derive(Clone, Debug, PartialEq, Eq)]
#[contracttype]
pub enum AdminKey {
    Signers,
    Threshold,
    PendingAdmin,
    AdminTimelock,
}

/// A proposed admin and the earliest ledger timestamp it may accept.
#[derive(Clone, Debug, PartialEq, Eq)]
#[contracttype]
pub struct PendingAdmin {
    pub address: Address,
    pub eligible_at: u64,
}

fn contains(list: &Vec<Address>, candidate: &Address) -> bool {
    list.iter().any(|item| item == *candidate)
}

/// Gives a freshly initialized contract a one-of-one signer set: the admin.
pub fn init(env: &Env, admin: &Address) {
    let mut signers = Vec::new(env);
    signers.push_back(admin.clone());
    crate::storage::set_instance(env, &AdminKey::Signers, &signers);
    crate::storage::set_instance(env, &AdminKey::Threshold, &1u32);
}

pub fn signers(env: &Env) -> Vec<Address> {
    env.storage()
        .instance()
        .get(&AdminKey::Signers)
        .unwrap_or(Vec::new(env))
}

pub fn threshold(env: &Env) -> u32 {
    env.storage()
        .instance()
        .get(&AdminKey::Threshold)
        .unwrap_or(0)
}

/// Requires at least `threshold` distinct current signers in `approvers`,
/// and that each of them authorizes the invocation. Fails with `err` on a
/// duplicate, a non-signer, or too few approvers.
pub fn require_quorum<E: Copy>(env: &Env, approvers: &Vec<Address>, err: E) -> Result<(), E> {
    let current = signers(env);
    let needed = threshold(env);
    if needed == 0 || current.is_empty() {
        return Err(err);
    }
    let mut seen: Vec<Address> = Vec::new(env);
    for approver in approvers.iter() {
        if !contains(&current, &approver) || contains(&seen, &approver) {
            return Err(err);
        }
        approver.require_auth();
        seen.push_back(approver);
    }
    if seen.len() < needed {
        return Err(err);
    }
    Ok(())
}

/// Replaces the signer set and threshold after validating them. Requires
/// `1 <= threshold <= signers.len() <= MAX_SIGNERS` with no duplicate signers.
pub fn set_config<E: Copy>(
    env: &Env,
    new_signers: &Vec<Address>,
    new_threshold: u32,
    err: E,
) -> Result<(), E> {
    let count = new_signers.len();
    if count == 0 || count > MAX_SIGNERS || new_threshold == 0 || new_threshold > count {
        return Err(err);
    }
    let mut seen: Vec<Address> = Vec::new(env);
    for signer in new_signers.iter() {
        if contains(&seen, &signer) {
            return Err(err);
        }
        seen.push_back(signer);
    }
    crate::storage::set_instance(env, &AdminKey::Signers, new_signers);
    crate::storage::set_instance(env, &AdminKey::Threshold, &new_threshold);
    Ok(())
}

pub fn timelock(env: &Env) -> u64 {
    env.storage()
        .instance()
        .get(&AdminKey::AdminTimelock)
        .unwrap_or(DEFAULT_ADMIN_TIMELOCK)
}

pub fn set_timelock(env: &Env, seconds: u64) {
    crate::storage::set_instance(env, &AdminKey::AdminTimelock, &seconds);
}

/// Records `new_admin` as pending. A later proposal replaces an earlier one
/// and restarts the timelock. Returns the pending record.
pub fn propose(env: &Env, new_admin: &Address) -> PendingAdmin {
    let pending = PendingAdmin {
        address: new_admin.clone(),
        eligible_at: env.ledger().timestamp() + timelock(env),
    };
    crate::storage::set_instance(env, &AdminKey::PendingAdmin, &pending);
    pending
}

pub fn pending(env: &Env) -> Option<PendingAdmin> {
    env.storage().instance().get(&AdminKey::PendingAdmin)
}

pub fn clear_pending(env: &Env) {
    env.storage().instance().remove(&AdminKey::PendingAdmin);
}

/// Checks that `candidate` is the pending admin and the timelock has elapsed.
/// `no_pending` is returned when nothing is pending or the address differs;
/// `too_early` when the timelock has not elapsed.
pub fn check_accept<E: Copy>(
    env: &Env,
    candidate: &Address,
    no_pending: E,
    too_early: E,
) -> Result<(), E> {
    let record = pending(env).ok_or(no_pending)?;
    if record.address != *candidate {
        return Err(no_pending);
    }
    if env.ledger().timestamp() < record.eligible_at {
        return Err(too_early);
    }
    Ok(())
}

/// Finishes an accepted transfer: clears the pending record and hands the
/// outgoing admin's signer seat to `new_admin`.
///
/// The outgoing admin's key may be the compromised one, so it must not keep a
/// signer seat: it could use it to propose itself again. If it holds no seat
/// the signer set is left alone. If the new admin is already a signer the
/// outgoing seat is dropped, and the threshold is lowered only when it would
/// otherwise be unreachable.
pub fn complete_transfer(env: &Env, old_admin: &Address, new_admin: &Address) {
    clear_pending(env);
    if old_admin == new_admin {
        return;
    }

    let current = signers(env);
    if contains(&current, old_admin) {
        let mut updated: Vec<Address> = Vec::new(env);
        for signer in current.iter() {
            let seat = if signer == *old_admin {
                new_admin.clone()
            } else {
                signer
            };
            if !contains(&updated, &seat) {
                updated.push_back(seat);
            }
        }
        crate::storage::set_instance(env, &AdminKey::Signers, &updated);
        if threshold(env) > updated.len() {
            crate::storage::set_instance(env, &AdminKey::Threshold, &updated.len());
        }
    }
}

/// Event action for an admin-transfer proposal (`AdminTransferProposed`).
pub fn proposed_symbol(env: &Env) -> Symbol {
    Symbol::new(env, "AdminTransferProposed")
}

/// Emits a governance event attributed to `actor`.
pub fn emit_governance(env: &Env, action: Symbol, actor: &Address, data: EventData) {
    events::emit(
        env,
        symbol_short!("admin"),
        action,
        0,
        actor,
        0,
        symbol_short!("na"),
        data,
    );
}
