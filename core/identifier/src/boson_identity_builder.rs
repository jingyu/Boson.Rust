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

use std::time::{Duration, SystemTime};

use serde::Serialize;
use serde_json::Value;
use unicode_normalization::UnicodeNormalization;

use boson_api::{as_secs, CryptoIdentity, Id};

use crate::{did_constants, DIDUrl, Error, Result};

pub(crate) trait BosonIdentityObjectBuilder {
    type BosonIdentityObject;

    fn trim_millis(date: SystemTime) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::new(as_secs!(date), 0)
    }

    fn now() -> SystemTime {
        Self::trim_millis(SystemTime::now())
    }

    fn normalize_str(value: &str) -> String {
        value.nfc().collect()
    }

    /// Validates and recursively normalizes a claim or service-property value to the canonical
    /// JSON subset shared with Java: non-null strings (NFC), booleans, 64-bit signed integers,
    /// arrays, and insertion-ordered objects with NFC-normalized string keys.
    ///
    /// Rejects `null`, floating-point numbers, integers outside signed 64-bit range, and any
    /// value that cannot serialize to JSON.
    fn normalize_value<T: Serialize>(value: &T) -> Result<Value> {
        let json = serde_json::to_value(value)?;
        Self::normalize_json_value(json)
    }

    fn normalize_json_value(value: Value) -> Result<Value> {
        match value {
            Value::Null => Err(Error::invalid_input("Claim/property value must not be null")),
            Value::Bool(b) => Ok(Value::Bool(b)),
            Value::Number(n) => {
                if n.is_f64() {
                    return Err(Error::invalid_input(
                        "Claim/property value must not be a floating-point number",
                    ));
                }
                if n.as_i64().is_none() {
                    return Err(Error::invalid_input(
                        "Claim/property integer value out of signed 64-bit range",
                    ));
                }
                Ok(Value::Number(n))
            }
            Value::String(s) => Ok(Value::String(Self::normalize_str(&s))),
            Value::Array(arr) => arr
                .into_iter()
                .map(Self::normalize_json_value)
                .collect::<Result<Vec<_>>>()
                .map(Value::Array),
            Value::Object(map) => {
                let mut normalized = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    normalized.insert(Self::normalize_str(&k), Self::normalize_json_value(v)?);
                }
                Ok(Value::Object(normalized))
            }
        }
    }

    /// Normalizes an object id relative to a subject.
    ///
    /// Bare ids become a DID URL fragment; full DID URLs must belong to the
    /// subject and include a fragment, matching the Java builder base class.
    fn normalize_subject_id(subject: &Id, id: &str) -> Result<DIDUrl> {
        if id.is_empty() {
            return Err(Error::invalid_state("id must not be empty"));
        }
        let id = Self::normalize_str(id);
        if !id.starts_with(did_constants::DID_SUFFIXED_SCHEME) {
            return Ok(DIDUrl::new(subject, None, None, Some(&id)));
        }

        let url = DIDUrl::parse(&id)?;
        if url.id() != Some(subject) {
            return Err(Error::invalid_state(format!(
                "id DID URL subject part must be did:boson:{subject}: {id}"
            )));
        }
        if url.fragment().is_none() {
            return Err(Error::invalid_state(format!(
                "id DID URL must include a fragment: {id}"
            )));
        }
        Ok(url)
    }

    fn identity(&self) -> &CryptoIdentity;
    fn build(&self) -> Result<Self::BosonIdentityObject>;
}
