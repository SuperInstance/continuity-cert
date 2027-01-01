use continuity_cert::{bind_retirement, IdentityId, RetirementError};

/// Real forget-cert 0.2.1 logical-erasure receipt, produced by a scratch
/// run of forget-cert 0.2.1 (`ErasureStore` seed `[7; 32]`, target `[0xab; 32]`).
const FCERT_HEX: &str = "46434552540100abababababababababababababababababababababababababababababababab0000002a0000000003e9000010f179f24539348476686c7f204f719adb6febaf3a8e039a14b8a90017afc4506ea7fdae6b48fdd63f607d527091688aceee4bd051c48ed0b53f205ff12742400000000000000000016ea7fdae6b48fdd63f607d527091688aceee4bd051c48ed0b53f205ff1274240aa22cbc9f479b4b47e4bec7bf4d0a074277ba1494eba518c31922c2e83849be3";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn retirement_hook_accepts_real_receipt_and_rejects_bad_magic() {
    let id = IdentityId::from_key_material(b"predecessor public key");
    let good = unhex(FCERT_HEX);
    let mut pass = 0usize;

    let bound = bind_retirement(id, &good).expect("real FCERT receipt");
    assert_eq!(bound.predecessor_id, id);
    pass += 1;

    let mut bad = good.clone();
    bad[0] ^= 1;
    assert_eq!(bind_retirement(id, &bad), Err(RetirementError::Magic));
    pass += 1;

    println!("retirement_hook {pass}/2");
    assert_eq!(pass, 2);
}
