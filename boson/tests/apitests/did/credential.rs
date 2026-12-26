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

use std::collections::HashMap;
use std::time::{Duration, SystemTime};

use boson::{did::Credential, CryptoIdentity, Id, Identity};
use serde_json::{json, Value};

const DAY: u64 = 24 * 60 * 60;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simple_credential() {
        let issuer = CryptoIdentity::new();
        let rc = Credential::builder(issuer.clone())
            .with_id("profile")
            .with_types(vec!["ProfileCredential"])
            .with_claims({
                let mut claims: HashMap<&str, String> = HashMap::new();
                claims.insert("name", "John Doe".into());
                claims.insert("email", "example@gmail.com".into());
                claims
            })
            .build();

        assert!(rc.is_ok());
        let cred = rc.unwrap();
        println!("Credential: {}", cred);

        assert_eq!(cred.id(), "profile");
        assert_eq!(cred.types().len(), 1);
        assert_eq!(cred.types()[0], "ProfileCredential");
        assert_eq!(cred.issuer(), issuer.id());
        assert_eq!(cred.subject().id(), issuer.id());
        assert_eq!(cred.subject().claims::<String>().len(), 2);

        let claims = cred.subject().claims::<String>();
        assert_eq!(claims.get("name"), Some(&"John Doe".to_string()));
        assert_eq!(claims.get("email"), Some(&"example@gmail.com".to_string()));

        assert!(cred.self_issued());
        assert!(cred.is_valid());
        assert!(cred.is_genuine());
        assert!(cred.validate().is_ok());

        let json = serde_json::to_string(&cred).unwrap();
        println!("Credential JSON: {}", json);
        let rc = serde_json::from_str::<Credential>(&json);
        assert!(rc.is_ok());
        let cred2 = rc.unwrap();
        assert_eq!(cred, cred2);
        assert_eq!(cred.to_string(), cred2.to_string());
        assert!(cred2.is_genuine());

        let cbor = serde_cbor::to_vec(&cred).unwrap();
        println!("Credential CBOR: {:?}", cbor);
        let rc = serde_cbor::from_slice::<Credential>(&cbor);
        assert!(rc.is_ok());
        let cred3 = rc.unwrap();
        assert_eq!(cred, cred3);
        assert_eq!(cred.to_string(), cred3.to_string());
        assert!(cred3.is_genuine());
    }

    #[test]
    fn test_complex_credential() {
        let issuer = CryptoIdentity::new();
        let subject = Id::random();
        let now = SystemTime::now();
        let rc = Credential::builder(issuer.clone())
            .with_id("profile")
            .with_types(vec!["Profile", "Test"])
            .with_name("Jane's Profile")
            .with_description("This is a test profile")
            .with_valid_from(now - Duration::from_secs(15 * DAY)) // 15 days ago
            .with_valid_until(now + Duration::from_secs(15 * DAY)) // 15 days in the future
            .with_subject(subject.clone())
            .with_claims({
                let mut claims: HashMap<&str, String> = HashMap::new();
                claims.insert("name", "Jane Doe".to_string());
                claims.insert("email", "cV9dX@example.com".to_string());
                claims.insert("phone", "+1-123-456-7890".to_string());
                claims.insert("address", "123 Main St, Anytown, USA".to_string());
                claims.insert("city", "Anytown".to_string());
                claims.insert("state", "CA".to_string());
                claims.insert("zip", "12345".to_string());
                claims.insert("country", "USA".to_string());
                claims
            })
            .build();

        assert!(rc.is_ok());
        let cred = rc.unwrap();
        println!("Credential: {}", cred);

        assert_eq!(cred.id(), "profile");
        assert_eq!(cred.types().len(), 2);
        assert_eq!(cred.types()[0], "Profile");
        assert_eq!(cred.types()[1], "Test");
        assert_eq!(cred.name(), Some("Jane's Profile"));
        assert_eq!(cred.description(), Some("This is a test profile"));
        assert_eq!(cred.issuer(), issuer.id());
        assert_eq!(cred.subject().id(), &subject);
        assert_eq!(cred.subject().claims::<String>().len(), 8);

        let claims = cred.subject().claims::<String>();
        assert_eq!(claims.get("name"), Some(&"Jane Doe".to_string()));
        assert_eq!(claims.get("email"), Some(&"cV9dX@example.com".to_string()));
        assert_eq!(claims.get("phone"), Some(&"+1-123-456-7890".to_string()));
        assert_eq!(
            claims.get("address"),
            Some(&"123 Main St, Anytown, USA".to_string())
        );
        assert_eq!(claims.get("city"), Some(&"Anytown".to_string()));
        assert_eq!(claims.get("state"), Some(&"CA".to_string()));
        assert_eq!(claims.get("zip"), Some(&"12345".to_string()));
        assert_eq!(claims.get("country"), Some(&"USA".to_string()));

        assert!(!cred.self_issued());
        assert!(cred.is_valid());
        assert!(cred.is_genuine());
        assert!(cred.validate().is_ok());

        let json = serde_json::to_string(&cred).unwrap();
        println!("Credential JSON: {}", json);
        let rc = serde_json::from_str::<Credential>(&json);
        assert!(rc.is_ok());
        let cred2 = rc.unwrap();
        assert_eq!(cred, cred2);
        assert_eq!(cred.to_string(), cred2.to_string());
        assert!(cred2.is_genuine());

        let cbor = serde_cbor::to_vec(&cred).unwrap();
        println!("Credential CBOR: {:?}", cbor);
        let rc = serde_cbor::from_slice::<Credential>(&cbor);
        assert!(rc.is_ok());
        let cred3 = rc.unwrap();
        assert_eq!(cred, cred3);
        assert_eq!(cred.to_string(), cred3.to_string());
        assert!(cred3.is_genuine());
    }

    #[test]
    fn test_before_valid_period() {
        let issuer = CryptoIdentity::new();
        let subject = Id::random();
        let now = SystemTime::now();
        let rc = Credential::builder(issuer.clone())
            .with_id("profile")
            .with_type("Profile")
            .with_type("Test")
            .with_valid_from(now + Duration::from_secs(15 * DAY)) // 15 days in the future
            .with_subject(subject.clone())
            .with_claims({
                let mut claims: HashMap<&str, String> = HashMap::new();
                claims.insert("name", "John Doe".to_string());
                claims.insert("passport", "123456789".to_string());
                claims.insert("credit", "9600".to_string());
                claims.insert("avatar", "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAUAAAAFCAYAAACNbyblAAAAHElEQVQI12P4//8/w38GIAXDIBKE0DHxgljNBAAO9TXL0Y4OHwAAAABJRU5ErkJggg==".to_string());
                claims
            }).build();

        assert!(rc.is_ok());
        let cred = rc.unwrap();
        assert_eq!(cred.issuer(), issuer.id());
        assert_eq!(cred.subject().id(), &subject);
        assert_eq!(cred.types().len(), 2);
        assert_eq!(cred.types()[0], "Profile");
        assert_eq!(cred.types()[1], "Test");

        assert!(!cred.self_issued());
        assert!(!cred.is_valid());
        assert!(cred.is_genuine());
        assert!(matches!(
            cred.validate(),
            Err(boson::identifier::Error::NotYetValid)
        ));

        let json = serde_json::to_string(&cred).unwrap();
        println!("Credential JSON: {}", json);
        let rc = serde_json::from_str::<Credential>(&json);
        assert!(rc.is_ok());
        let cred2 = rc.unwrap();
        assert_eq!(cred, cred2);
        assert_eq!(cred.to_string(), cred2.to_string());
        assert!(cred2.is_genuine());
    }

    #[test]
    fn test_expired() {
        let issuer = CryptoIdentity::new();
        let now = SystemTime::now();

        let rc = Credential::builder(issuer.clone())
            .with_id("emailCredential")
            .with_types(vec!["Email"])
            .with_valid_from(now - Duration::from_secs(15 * DAY)) // 15 days ago
            .with_valid_until(now - Duration::from_secs(DAY)) // 1 day ago
            .with_claim::<&str>("email", "John Doe")
            .with_claim::<&str>("email", "cV9dX@example.com")
            .build();

        assert!(rc.is_ok());
        let cred = rc.unwrap();
        assert_eq!(cred.issuer(), issuer.id());
        assert_eq!(cred.subject().id(), issuer.id());

        assert!(cred.self_issued());
        assert!(!cred.is_valid());
        assert!(cred.is_genuine());
        assert!(matches!(
            cred.validate(),
            Err(boson::identifier::Error::Expired)
        ));

        let json = serde_json::to_string(&cred).unwrap();
        println!("Credential JSON: {}", json);
        let rc = serde_json::from_str::<Credential>(&json);
        assert!(rc.is_ok());
        let cred2 = rc.unwrap();
        assert_eq!(cred, cred2);
        assert_eq!(cred.to_string(), cred2.to_string());
        assert!(cred2.is_genuine());
    }

    #[test]
    fn test_canonical_json_claims_round_trip_and_unsupported_values_rejected() {
        let issuer = CryptoIdentity::new();

        let cred = Credential::builder(issuer.clone())
            .with_id("canonical")
            .with_type("Canonical")
            .with_claim("cafe\u{0301}", "Cafe\u{0301}")
            .with_claim("verified", true)
            .with_claim("level", 42i64)
            .with_claim("roles", vec!["admin", "member"])
            .with_claim("address", json!({"city": "Cafe\u{0301}", "zip": 94107}))
            .build()
            .unwrap();

        assert!(cred.is_genuine());

        let assert_claims = |c: &Credential| {
            let subject = c.subject();
            assert_eq!(subject.claim::<String>("caf\u{00e9}").as_deref(), Some("Caf\u{00e9}"));
            assert_eq!(subject.claim::<bool>("verified"), Some(true));
            assert_eq!(subject.claim::<i64>("level"), Some(42));
            assert_eq!(
                subject.claim::<Vec<String>>("roles"),
                Some(vec!["admin".to_string(), "member".to_string()])
            );
            assert_eq!(
                subject.claim::<Value>("address"),
                Some(json!({"city": "Caf\u{00e9}", "zip": 94107}))
            );
        };

        assert_claims(&cred);

        let from_json: Credential =
            serde_json::from_str(&serde_json::to_string(&cred).unwrap()).unwrap();
        assert_eq!(cred, from_json);
        assert!(from_json.is_genuine());
        assert_claims(&from_json);

        let from_cbor: Credential =
            serde_cbor::from_slice(&serde_cbor::to_vec(&cred).unwrap()).unwrap();
        assert_eq!(cred, from_cbor);
        assert!(from_cbor.is_genuine());
        assert_claims(&from_cbor);

        assert!(Credential::builder(issuer.clone())
            .with_id("bad")
            .with_claim("score", 3.25f64)
            .build()
            .is_err());
        assert!(Credential::builder(issuer.clone())
            .with_id("bad")
            .with_claim("missing", Value::Null)
            .build()
            .is_err());
        assert!(Credential::builder(issuer)
            .with_id("bad")
            .with_claim("big", u64::MAX)
            .build()
            .is_err());
    }
}
