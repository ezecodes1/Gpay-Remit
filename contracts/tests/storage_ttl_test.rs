//! Storage TTL tests (#531, #494).
//! Covers: a persistent entry survives past the default TTL once `bump_all` has
//! run, `bump_all` is admin-only, and a second bump after the first keeps the
//! entry alive across more than 7 days of ledgers.

use gpay_remit_contracts::payment_escrow::{
    Asset, Error, PaymentEscrowContract, PaymentEscrowContractClient,
};
use gpay_remit_contracts::remittance_hub::{RemittanceHubContract, RemittanceHubContractClient};
use soroban_sdk::{
    testutils::{storage::Instance as _, Address as _, Ledger},
    Address, Env, String,
};

/// Roughly one ledger every 5 seconds.
const LEDGERS_PER_DAY: u32 = 17_280;

fn setup_hub<'a>(env: &Env) -> (RemittanceHubContractClient<'a>, Address) {
    env.mock_all_auths();
    let contract_id = env.register_contract(None, RemittanceHubContract);
    let client = RemittanceHubContractClient::new(env, &contract_id);
    let admin = Address::generate(env);
    client.init_hub(&admin, &admin, &admin, &300);
    (client, admin)
}

fn advance_days(env: &Env, days: u32) {
    env.ledger().with_mut(|li| {
        li.sequence_number += days * LEDGERS_PER_DAY;
    });
}

#[test]
fn test_indexed_entry_survives_past_initial_ttl_after_bump_all() {
    let env = Env::default();
    let (client, admin) = setup_hub(&env);
    let treasury = Address::generate(&env);
    client.set_treasury(&admin, &treasury);

    // Initial write extends the entry to about 30 days. Bump at day 25 extends
    // it again, so it is still present at day 50.
    advance_days(&env, 25);
    client.bump_all(&admin);
    advance_days(&env, 25);

    assert_eq!(client.get_treasury(), Some(treasury));
}

#[test]
fn test_entry_expires_without_bump_all() {
    let env = Env::default();
    let (client, admin) = setup_hub(&env);
    let treasury = Address::generate(&env);
    client.set_treasury(&admin, &treasury);

    // No bump: the entry passes its ~30 day extension and is archived.
    advance_days(&env, 50);

    // Reading an archived entry fails until it is restored.
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| client.get_treasury())).is_err()
    );
}

#[test]
fn test_bump_all_rejects_non_admin() {
    let env = Env::default();
    let (client, _admin) = setup_hub(&env);
    let attacker = Address::generate(&env);

    assert!(client.try_bump_all(&attacker).is_err());
}

// ── Escrow contract: state lives in instance storage (#494) ──────────────────

fn setup_escrow<'a>(env: &Env) -> (PaymentEscrowContractClient<'a>, Address, u64) {
    env.mock_all_auths();
    // Network-like settings: without an extension, entries live about 7 days.
    env.ledger().with_mut(|li| {
        li.min_persistent_entry_ttl = 7 * LEDGERS_PER_DAY;
    });
    let contract_id = env.register_contract(None, PaymentEscrowContract);
    let client = PaymentEscrowContractClient::new(env, &contract_id);
    let admin = Address::generate(env);
    client.init_escrow(&admin);

    let asset = Asset {
        code: String::from_str(env, "USDC"),
        issuer: Address::generate(env),
    };
    client.add_supported_asset(&admin, &asset);
    let escrow_id = client.create_escrow(
        &Address::generate(env),
        &Address::generate(env),
        &1_000,
        &asset,
        &(env.ledger().timestamp() + 1_000_000),
        &String::from_str(env, ""),
    );
    (client, admin, escrow_id)
}

fn instance_ttl(env: &Env, contract: &Address) -> u32 {
    env.as_contract(contract, || env.storage().instance().get_ttl())
}

#[test]
fn test_escrow_write_extends_instance_ttl_past_7_days() {
    let env = Env::default();
    let (client, _admin, escrow_id) = setup_escrow(&env);

    // The write extended the instance to about 30 days, not the default 7.
    assert!(instance_ttl(&env, &client.address) > 29 * LEDGERS_PER_DAY);

    advance_days(&env, 20);
    assert!(instance_ttl(&env, &client.address) > 9 * LEDGERS_PER_DAY);
    assert_eq!(client.get_escrow(&escrow_id).unwrap().amount, 1_000);
}

#[test]
fn test_escrow_survives_60_days_with_weekly_keeper() {
    let env = Env::default();
    let (client, admin, escrow_id) = setup_escrow(&env);

    for _ in 0..9 {
        advance_days(&env, 7);
        client.bump_all(&admin);
        // Each run renews the full window, so up to three missed runs are safe.
        assert!(instance_ttl(&env, &client.address) > 29 * LEDGERS_PER_DAY);
    }

    assert_eq!(client.get_escrow(&escrow_id).unwrap().amount, 1_000);
}

#[test]
fn test_escrow_bump_all_rejects_non_admin() {
    let env = Env::default();
    let (client, _admin, _escrow_id) = setup_escrow(&env);

    assert_eq!(
        client.try_bump_all(&Address::generate(&env)),
        Err(Ok(Error::UnauthorizedCaller))
    );
}

#[test]
fn test_hub_bump_all_extends_instance() {
    let env = Env::default();
    let (client, admin) = setup_hub(&env);

    advance_days(&env, 20);
    client.bump_all(&admin);

    // The hub keeps its signer set and version in instance storage.
    assert!(instance_ttl(&env, &client.address) > 29 * LEDGERS_PER_DAY);
}
