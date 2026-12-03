use anyhow::Result;
use bilattice::{HybridSignature, MlDsaSignature, SignedContent, generate_keypair, sign, verify};
use oqs::sig;

#[test]
fn verify_roundtrip() -> Result<()> {
    let (_enc_alice, sig_alice) = generate_keypair()?;
    let plaintext = b"elenasigmalera";

    let signed = sign(plaintext.to_vec(), &sig_alice.kp_sec)?;
    let verification = verify(&signed, &sig_alice.kp_pub);

    assert!(
        verification.is_ok(),
        "signature verification failed: {verification:?}"
    );

    Ok(())
}

#[test]
fn verify_fails_when_signed_content_is_tampered() -> Result<()> {
    let (_enc_alice, sig_alice) = generate_keypair()?;

    let mut signed = sign(b"original".to_vec(), &sig_alice.kp_sec)?;
    signed.content[0] ^= 1;

    let verification = verify(&signed, &sig_alice.kp_pub);
    assert!(
        verification.is_err(),
        "tampered signed content verified unexpectedly"
    );

    Ok(())
}

#[test]
fn verify_fails_with_wrong_sender_public_key() -> Result<()> {
    let (_enc_alice, sig_alice) = generate_keypair()?;
    let (_enc_mallory, sig_mallory) = generate_keypair()?;

    let signed = sign(b"message from alice".to_vec(), &sig_alice.kp_sec)?;

    let verification = verify(&signed, &sig_mallory.kp_pub);
    assert!(
        verification.is_err(),
        "signature verified against the wrong sender public key"
    );

    Ok(())
}

#[test]
fn signatures_are_not_valid_over_raw_content() -> Result<()> {
    oqs::init();
    let (_enc_alice, sig_alice) = generate_keypair()?;
    let content = b"domain separated";

    let signed = sign(content.to_vec(), &sig_alice.kp_sec)?;

    assert!(
        sig_alice
            .kp_pub
            .ed25519
            .verify_strict(content, &signed.signature.ed25519)
            .is_err(),
        "Ed25519 signature verified over raw content"
    );

    let sig_alg = sig::Sig::new(sig::Algorithm::MlDsa65)?;
    let dilithium_signature = sig_alg
        .signature_from_bytes(signed.signature.dilithium.as_bytes())
        .expect("signed ML-DSA signature bytes should reconstruct");
    assert!(
        sig_alg
            .verify(content, dilithium_signature, &sig_alice.kp_pub.dilithium)
            .is_err(),
        "ML-DSA signature verified without a context string"
    );

    Ok(())
}

#[test]
fn hybrid_signature_reconstructs_from_raw_bytes() -> Result<()> {
    let (_enc_alice, sig_alice) = generate_keypair()?;
    let signed = sign(b"raw bytes roundtrip".to_vec(), &sig_alice.kp_sec)?;

    let rebuilt_signature = HybridSignature::from_bytes(
        signed.signature.dilithium.as_bytes().to_vec(),
        &signed.signature.ed25519.to_bytes(),
    )?;
    let rebuilt = SignedContent {
        content: signed.content.clone(),
        signature: rebuilt_signature,
    };

    assert!(verify(&rebuilt, &sig_alice.kp_pub).is_ok());
    Ok(())
}

#[test]
fn ml_dsa_signature_rejects_too_long_bytes() -> Result<()> {
    oqs::init();
    let sig_alg = sig::Sig::new(sig::Algorithm::MlDsa65)?;
    let too_long = vec![0u8; sig_alg.length_signature() + 1];

    assert!(MlDsaSignature::from_bytes(too_long).is_err());
    Ok(())
}

#[test]
fn ml_dsa_signature_deserialization_enforces_length() -> Result<()> {
    oqs::init();
    let length = sig::Sig::new(sig::Algorithm::MlDsa65)?.length_signature();
    for invalid_length in [length - 1, length + 1] {
        let wire = serde_json::to_vec(&vec![0u8; invalid_length])?;
        assert!(serde_json::from_slice::<MlDsaSignature>(&wire).is_err());
    }

    let (_, sender) = generate_keypair()?;
    let signed = sign(b"saved message".to_vec(), &sender.kp_sec)?;
    let wire = serde_json::to_vec(&signed)?;
    let restored = serde_json::from_slice::<SignedContent>(&wire)?;
    assert_eq!(restored, signed);
    assert!(verify(&restored, &sender.kp_pub).is_ok());
    Ok(())
}

#[test]
fn ed25519_signature_keeps_its_wire_encoding() -> Result<()> {
    let (_, sender) = generate_keypair()?;
    let signed = sign(b"wire format".to_vec(), &sender.kp_sec)?;
    let wire = serde_json::to_value(&signed.signature)?;
    assert_eq!(
        wire["ed25519"],
        serde_json::to_value(signed.signature.ed25519_bytes().as_slice())?
    );
    Ok(())
}

#[test]
fn verify_reports_each_failed_signature_independently() -> Result<()> {
    let (_, sender) = generate_keypair()?;
    let first = sign(b"first".to_vec(), &sender.kp_sec)?;
    let second = sign(b"second".to_vec(), &sender.kp_sec)?;

    let mixed = HybridSignature::from_parts(first.signature.dilithium, second.signature.ed25519);
    let mut signed = SignedContent {
        content: first.content,
        signature: mixed,
    };
    let errors = verify(&signed, &sender.kp_pub).unwrap_err();
    assert!(errors.dilithium.is_none());
    assert!(errors.ed25519.is_some());

    signed.content = second.content;
    let errors = verify(&signed, &sender.kp_pub).unwrap_err();
    assert!(errors.dilithium.is_some());
    assert!(errors.ed25519.is_none());
    Ok(())
}
