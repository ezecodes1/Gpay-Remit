use soroban_sdk::{contracttype, symbol_short, Env, IntoVal, Symbol, Val, Vec};

const DEFAULT_STORAGE_THRESHOLD: u32 = 100_000;

#[derive(Clone, Copy)]
#[contracttype]
pub enum StorageKey {
    EntryCount,
    Threshold,
}

/// Increment or decrement the contract's tracked storage entry count.
pub fn track_storage_entry(env: &Env, added: bool) {
    let mut count: u32 = env
        .storage()
        .instance()
        .get(&StorageKey::EntryCount)
        .unwrap_or(0);
    count = if added {
        count.saturating_add(1)
    } else {
        count.saturating_sub(1)
    };
    set_instance(env, &StorageKey::EntryCount, &count);

    let threshold: u32 = env
        .storage()
        .instance()
        .get(&StorageKey::Threshold)
        .unwrap_or(DEFAULT_STORAGE_THRESHOLD);
    if count > threshold {
        env.events().publish(
            (symbol_short!("storage"), symbol_short!("alert")),
            (count, threshold),
        );
    }
}

/// Set the storage entry threshold that emits an alert event.
pub fn set_storage_threshold(env: &Env, threshold: u32) {
    set_instance(env, &StorageKey::Threshold, &threshold);
}

/// View the total number of tracked persistent and instance storage entries.
pub fn get_storage_size(env: &Env) -> u32 {
    env.storage()
        .instance()
        .get(&StorageKey::EntryCount)
        .unwrap_or(0)
}

pub fn storage_event_payload(env: &Env) -> (u32, u32) {
    let count = get_storage_size(env);
    let threshold = env
        .storage()
        .instance()
        .get(&StorageKey::Threshold)
        .unwrap_or(DEFAULT_STORAGE_THRESHOLD);
    (count, threshold)
}

pub fn storage_alert_name() -> Symbol {
    symbol_short!("storage")
}

/// Ledgers before expiry at which a persistent entry is extended (about 7 days at 5s per ledger).
pub const PERSISTENT_TTL_THRESHOLD: u32 = 120_960;
/// Ledgers an entry is extended to on each write (about 30 days).
pub const PERSISTENT_TTL_EXTEND_TO: u32 = 518_400;

/// `bump_all` extends any entry that has less than this left (about 29 days), so
/// every keeper run renews entries to the full 30 days. Reusing the 7-day write
/// threshold would skip entries until their last week, where one missed weekly
/// run could let them expire.
pub const KEEPER_TTL_THRESHOLD: u32 = PERSISTENT_TTL_EXTEND_TO - 17_280;

/// Write an instance entry and extend the TTL of the contract instance (and
/// its code), so state kept in instance storage does not expire.
pub fn set_instance<K, V>(env: &Env, key: &K, value: &V)
where
    K: IntoVal<Env, Val>,
    V: IntoVal<Env, Val>,
{
    env.storage().instance().set(key, value);
    env.storage()
        .instance()
        .extend_ttl(PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND_TO);
}

/// Write a persistent entry and extend its TTL, so data written through this
/// path does not expire after the default ~7 days.
pub fn set_persistent<K, V>(env: &Env, key: &K, value: &V)
where
    K: IntoVal<Env, Val>,
    V: IntoVal<Env, Val>,
{
    env.storage().persistent().set(key, value);
    env.storage()
        .persistent()
        .extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND_TO);
}

/// Subsystem index names. Each persistent write made through
/// `set_persistent_indexed` records its key under one of these, so `bump_all`
/// can extend every indexed entry without listing storage.
pub fn subsystems() -> [Symbol; 5] {
    [
        symbol_short!("hub"),
        symbol_short!("kyc"),
        symbol_short!("aml"),
        symbol_short!("escrow"),
        symbol_short!("pause"),
    ]
}

/// Like `set_persistent`, but also records the key in the subsystem's index so
/// `bump_all` can extend it later. Keys written before indexing was added are
/// not in the index and are not covered by `bump_all`.
pub fn set_persistent_indexed<K, V>(env: &Env, subsystem: Symbol, key: &K, value: &V)
where
    K: IntoVal<Env, Val> + Clone,
    V: IntoVal<Env, Val>,
{
    let was_present = env.storage().persistent().has(key);
    set_persistent(env, key, value);

    // Keep the on-chain storage gauge in sync with the writes made through
    // the indexed persistence API.  Counting only first writes avoids
    // inflating the value when a record is updated.
    if !was_present {
        track_storage_entry(env, true);
    }

    let key_val: Val = key.clone().into_val(env);
    let mut index: Vec<Val> = env
        .storage()
        .persistent()
        .get(&subsystem)
        .unwrap_or_else(|| Vec::new(env));
    if !index.contains(&key_val) {
        index.push_back(key_val);
        env.storage().persistent().set(&subsystem, &index);
    }
    env.storage().persistent().extend_ttl(
        &subsystem,
        PERSISTENT_TTL_THRESHOLD,
        PERSISTENT_TTL_EXTEND_TO,
    );
}

/// Return the configured storage-entry alert threshold.
pub fn get_storage_threshold(env: &Env) -> u32 {
    env.storage()
        .instance()
        .get(&StorageKey::Threshold)
        .unwrap_or(DEFAULT_STORAGE_THRESHOLD)
}

/// Extend the TTL of every indexed entry in every subsystem, of the indexes
/// themselves, and of the contract instance and its code. Entries that no longer
/// exist are skipped.
pub fn bump_all(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(KEEPER_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND_TO);
    for subsystem in subsystems().iter() {
        let Some(index) = env
            .storage()
            .persistent()
            .get::<Symbol, Vec<Val>>(subsystem)
        else {
            continue;
        };
        for key in index.iter() {
            if env.storage().persistent().has(&key) {
                env.storage().persistent().extend_ttl(
                    &key,
                    KEEPER_TTL_THRESHOLD,
                    PERSISTENT_TTL_EXTEND_TO,
                );
            }
        }
        env.storage().persistent().extend_ttl(
            subsystem,
            KEEPER_TTL_THRESHOLD,
            PERSISTENT_TTL_EXTEND_TO,
        );
    }
}
