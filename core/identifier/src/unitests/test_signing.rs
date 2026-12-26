// Copyright (c) 2023 -      bosonnetwork.io
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use std::{
    collections::HashMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::{json, Map, Value};

use boson_api::{signature, CryptoIdentity, Id, Identity};

use crate::{
    card::Service as CardService,
    w3c::{DIDDocument, VerifiableCredential, VerifiablePresentation},
    Card, Credential, Error, Vouch,
};

fn trimmed_now() -> SystemTime {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn legacy_cbor_credential(issuer: &CryptoIdentity, name: &str, signed_at: SystemTime) -> Credential {
    let mut claims = Map::new();
    claims.insert("name".to_string(), json!(name));
    let unsigned = Credential::unsigned(
        "profile".to_string(),
        Some(vec!["BosonProfile".to_string()]),
        None,
        None,
        Some(*issuer.id()),
        None,
        None,
        *issuer.id(),
        claims,
        None,
    )
    .stamp_signed_at(signed_at);
    let legacy_sig = issuer.sign(&unsigned.to_bytes().unwrap()).unwrap();
    Credential::signed(unsigned, None, Some(legacy_sig))
}

#[test]
fn card_sign_data_uses_utf8_json_and_legacy_cbor_fallback_works() {
    let identity = CryptoIdentity::new();
    let card = Card::builder(identity.clone())
        .with_credential_by_claims("profile", "BosonProfile", HashMap::from([("name", "Alice")]))
        .unwrap()
        .with_service::<&str>(
            "homeNode",
            "BosonHomeNode",
            &Id::random().to_base58(),
            HashMap::new(),
        )
        .unwrap()
        .build()
        .unwrap();

    let sign_data = card.to_sign_data();
    assert_eq!(sign_data[0], b'{');

    let unsigned = Card::signed(
        Card::unsigned(
            *card.id(),
            Some(card.credentials().into_iter().cloned().collect()),
            Some(card.services().into_iter().cloned().collect()),
            None,
        ),
        card.signed_at(),
        None,
    );
    assert_eq!(sign_data, unsigned.to_string().into_bytes());
    assert!(signature::verify(
        &sign_data,
        card.signature(),
        &identity.id().to_signature_key()
    ));
    assert!(!signature::verify(
        &unsigned.to_bytes().unwrap(),
        card.signature(),
        &identity.id().to_signature_key()
    ));

    // Legacy CBOR-signed Credential inside a legacy CBOR-signed Card.
    let signed_at = trimmed_now();
    let legacy_cred = legacy_cbor_credential(&identity, "Legacy Alice", signed_at);
    let unsigned_card = Card::signed(
        Card::unsigned(
            *identity.id(),
            Some(vec![legacy_cred]),
            Some(vec![CardService::new(
                "homeNode".to_string(),
                "BosonHomeNode".to_string(),
                Id::random().to_base58(),
                Map::new(),
            )]),
            None,
        ),
        Some(signed_at),
        None,
    );
    let legacy_sig = identity.sign(&unsigned_card.to_bytes().unwrap()).unwrap();
    let legacy_card = Card::signed(unsigned_card, Some(signed_at), Some(legacy_sig));

    assert!(!signature::verify(
        &legacy_card.to_sign_data(),
        legacy_card.signature(),
        &identity.id().to_signature_key()
    ));
    assert!(legacy_card.is_genuine());
    assert!(legacy_card.validate().is_ok());
    assert!(legacy_card.credential("profile").unwrap().is_genuine());

    let from_cbor = Card::parse_bytes(&legacy_card.to_bytes().unwrap()).unwrap();
    assert!(from_cbor.is_genuine());
    assert!(from_cbor.credential("profile").unwrap().is_genuine());

    let from_json = Card::parse(&legacy_card.to_string()).unwrap();
    assert!(from_json.is_genuine());
    assert!(from_json.credential("profile").unwrap().is_genuine());

    // W3C DIDDocument delegates verification through compact Card and shares legacy fallback.
    let doc = DIDDocument::from_card(&legacy_card);
    assert!(doc.is_genuine());
    assert!(doc.validate().is_ok());
    assert!(doc.credential("profile").unwrap().is_genuine());

    let doc_from_json = DIDDocument::parse(&doc.to_string()).unwrap();
    assert!(doc_from_json.is_genuine());
    assert!(doc_from_json.credential("profile").unwrap().is_genuine());

    let doc_from_cbor = DIDDocument::parse_bytes(&doc.to_bytes().unwrap()).unwrap();
    assert!(doc_from_cbor.is_genuine());
    assert!(doc_from_cbor.credential("profile").unwrap().is_genuine());
}

#[test]
fn credential_sign_data_uses_utf8_json_and_legacy_cbor_fallback_works() {
    let issuer = CryptoIdentity::new();
    let cred = Credential::builder(issuer.clone())
        .with_id("profile")
        .with_type("BosonProfile")
        .with_claim("name", "Alice")
        .build()
        .unwrap();

    let sign_data = cred.to_sign_data();
    assert_eq!(sign_data[0], b'{');

    let unsigned = Credential::signed(cred.clone(), None, None);
    assert_eq!(sign_data, unsigned.to_string().into_bytes());
    assert!(signature::verify(
        &sign_data,
        cred.signature(),
        &issuer.id().to_signature_key()
    ));
    assert!(!signature::verify(
        &unsigned.to_bytes().unwrap(),
        cred.signature(),
        &issuer.id().to_signature_key()
    ));

    let signed_at = trimmed_now();
    let legacy = legacy_cbor_credential(&issuer, "Legacy Alice", signed_at);
    assert!(!signature::verify(
        &legacy.to_sign_data(),
        legacy.signature(),
        &issuer.id().to_signature_key()
    ));
    assert!(legacy.is_genuine());
    assert!(legacy.validate().is_ok());
    assert!(Credential::parse_bytes(&legacy.to_bytes().unwrap())
        .unwrap()
        .is_genuine());
    assert!(Credential::parse(&legacy.to_string()).unwrap().is_genuine());

    // W3C VerifiableCredential delegates verification through compact Credential.
    let vc = VerifiableCredential::from_credential(&legacy);
    assert!(vc.is_genuine());
    assert!(vc.validate().is_ok());
    assert!(VerifiableCredential::parse(&vc.to_string())
        .unwrap()
        .is_genuine());
    assert!(VerifiableCredential::parse_bytes(&vc.to_bytes().unwrap())
        .unwrap()
        .is_genuine());
}

#[test]
fn vouch_sign_data_uses_utf8_json_and_legacy_cbor_fallback_works() {
    let holder = CryptoIdentity::new();
    let vouch = Vouch::builder(holder.clone())
        .with_id("v1")
        .with_type("TestVouch")
        .with_credential_by_claims("profile", "BosonProfile", HashMap::from([("name", "Alice")]))
        .unwrap()
        .build()
        .unwrap();

    let sign_data = vouch.to_sign_data();
    assert_eq!(sign_data[0], b'{');

    let unsigned = Vouch::signed(vouch.clone(), None, None);
    assert_eq!(sign_data, unsigned.to_string().into_bytes());
    assert!(signature::verify(
        &sign_data,
        vouch.signature(),
        &holder.id().to_signature_key()
    ));
    assert!(!signature::verify(
        &unsigned.to_bytes().unwrap(),
        vouch.signature(),
        &holder.id().to_signature_key()
    ));

    let signed_at = trimmed_now();
    let legacy_cred = legacy_cbor_credential(&holder, "Legacy Alice", signed_at);
    let unsigned_vouch = Vouch::unsigned(
        Some("v1".to_string()),
        Some(vec!["TestVouch".to_string()]),
        *holder.id(),
        vec![legacy_cred],
        None,
    )
    .stamp_signed_at(signed_at);
    let legacy_sig = holder.sign(&unsigned_vouch.to_bytes().unwrap()).unwrap();
    let legacy_vouch = Vouch::signed(unsigned_vouch, None, Some(legacy_sig));

    assert!(!signature::verify(
        &legacy_vouch.to_sign_data(),
        legacy_vouch.signature(),
        &holder.id().to_signature_key()
    ));
    assert!(legacy_vouch.is_genuine());
    assert!(legacy_vouch.validate().is_ok());
    assert!(Vouch::parse_bytes(&legacy_vouch.to_bytes().unwrap())
        .unwrap()
        .is_genuine());
    assert!(Vouch::parse(&legacy_vouch.to_string()).unwrap().is_genuine());

    // W3C VerifiablePresentation delegates envelope check to Vouch::is_envelope_genuine.
    let vp = VerifiablePresentation::from_vouch(&legacy_vouch);
    assert!(vp.is_genuine());
    assert!(vp.validate().is_ok());
    assert!(VerifiablePresentation::parse(&vp.to_string())
        .unwrap()
        .is_genuine());
    assert!(VerifiablePresentation::parse_bytes(&vp.to_bytes().unwrap())
        .unwrap()
        .is_genuine());
}

#[test]
fn w3c_is_genuine_rejects_malformed_ids_and_invalid_proof_metadata() {
    let identity = CryptoIdentity::new();
    let vc = VerifiableCredential::builder(identity.clone())
        .with_id("profile")
        .unwrap()
        .with_type("BosonProfile", "")
        .unwrap()
        .with_claim("name", "Alice")
        .build()
        .unwrap();
    assert!(vc.is_genuine());

    // Non-DID-URL id must fail verification without panicking.
    let mut vc_json: Value = serde_json::from_str(&vc.to_string()).unwrap();
    vc_json["id"] = json!("not-a-did-url");
    let bad_id_vc = VerifiableCredential::parse(&vc_json.to_string()).unwrap();
    assert!(!bad_id_vc.is_genuine());
    assert!(matches!(bad_id_vc.validate(), Err(Error::InvalidSignature(_))));

    // Wrong proofPurpose must be rejected by Proof::is_valid_for before signature check.
    let mut vc_json: Value = serde_json::from_str(&vc.to_string()).unwrap();
    vc_json["proof"]["proofPurpose"] = json!("capabilityInvocation");
    let bad_purpose_vc = VerifiableCredential::parse(&vc_json.to_string()).unwrap();
    assert!(!bad_purpose_vc.is_genuine());
    assert!(matches!(
        bad_purpose_vc.validate(),
        Err(Error::InvalidSignature(_))
    ));

    // Same for DIDDocument.
    let doc = DIDDocument::builder(identity.clone()).build().unwrap();
    let mut doc_json: Value = serde_json::from_str(&doc.to_string()).unwrap();
    doc_json["proof"]["proofPurpose"] = json!("capabilityDelegation");
    let bad_purpose_doc = DIDDocument::parse(&doc_json.to_string()).unwrap();
    assert!(!bad_purpose_doc.is_genuine());
    assert!(matches!(
        bad_purpose_doc.validate(),
        Err(Error::InvalidSignature(_))
    ));

    // Same for VerifiablePresentation with malformed id or wrong proofPurpose.
    let vp = VerifiablePresentation::builder(identity)
        .with_id("vp1")
        .unwrap()
        .with_credential(vc)
        .build()
        .unwrap();
    let mut vp_json: Value = serde_json::from_str(&vp.to_string()).unwrap();
    vp_json["id"] = json!("not-a-did-url");
    let bad_id_vp = VerifiablePresentation::parse(&vp_json.to_string()).unwrap();
    assert!(!bad_id_vp.is_genuine());
    assert!(matches!(bad_id_vp.validate(), Err(Error::InvalidSignature(_))));

    let mut vp_json: Value = serde_json::from_str(&vp.to_string()).unwrap();
    vp_json["proof"]["proofPurpose"] = json!("capabilityInvocation");
    let bad_purpose_vp = VerifiablePresentation::parse(&vp_json.to_string()).unwrap();
    assert!(!bad_purpose_vp.is_genuine());
    assert!(matches!(
        bad_purpose_vp.validate(),
        Err(Error::InvalidSignature(_))
    ));
}

#[test]
fn canonical_json_validation_rejects_floats_nulls_and_out_of_range_integers() {
    let identity = CryptoIdentity::new();

    // Credential rejects float, null, u64 > i64::MAX, and nested float/null.
    assert!(Credential::builder(identity.clone())
        .with_id("c1")
        .with_type("Test")
        .with_claim("ratio", 1.5f64)
        .build()
        .is_err());
    assert!(Credential::builder(identity.clone())
        .with_id("c1")
        .with_type("Test")
        .with_claim("ratio", 0.5f32)
        .build()
        .is_err());
    assert!(Credential::builder(identity.clone())
        .with_id("c1")
        .with_type("Test")
        .with_claim("missing", Option::<String>::None)
        .build()
        .is_err());
    assert!(Credential::builder(identity.clone())
        .with_id("c1")
        .with_type("Test")
        .with_claim("tooBig", u64::MAX)
        .build()
        .is_err());
    assert!(Credential::builder(identity.clone())
        .with_id("c1")
        .with_type("Test")
        .with_claim("nested", json!({"ok": 1, "bad": [1.25]}))
        .build()
        .is_err());

    // Card::builder().with_service rejects float, null, and out-of-range integer.
    assert!(Card::builder(identity.clone())
        .with_service("svc", "Test", "https://example.com", HashMap::from([("w", 1.5f64)]))
        .is_err());
    assert!(Card::builder(identity.clone())
        .with_service(
            "svc",
            "Test",
            "https://example.com",
            HashMap::from([("n", Value::Null)]),
        )
        .is_err());
    assert!(Card::builder(identity.clone())
        .with_service("svc", "Test", "https://example.com", HashMap::from([("big", u64::MAX)]))
        .is_err());

    // DIDDocument::builder().with_service rejects float and null.
    assert!(DIDDocument::builder(identity.clone())
        .with_service("svc", "Test", "https://example.com", HashMap::from([("w", 2.5f64)]))
        .is_err());
    assert!(DIDDocument::builder(identity.clone())
        .with_service(
            "svc",
            "Test",
            "https://example.com",
            HashMap::from([("nested", json!({"x": null}))]),
        )
        .is_err());

    // VerifiableCredential rejects float and null.
    assert!(VerifiableCredential::builder(identity.clone())
        .with_id("vc1")
        .unwrap()
        .with_type("Test", "")
        .unwrap()
        .with_claim("score", 3.25f64)
        .build()
        .is_err());
    assert!(VerifiableCredential::builder(identity)
        .with_id("vc1")
        .unwrap()
        .with_type("Test", "")
        .unwrap()
        .with_claim("empty", Value::Null)
        .build()
        .is_err());
}
