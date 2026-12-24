// Copyright (c) 2026 -      bosonnetwork.io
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

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use boson_api::{PeerInfo, Value, cryptobox::Nonce};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use serde_json::Value as JsonValue;

use crate::Result;

pub(crate) struct WireValue(pub(crate) Value);

impl<'de> Deserialize<'de> for WireValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let mut json = incoming(deserializer)?;
        if let Some(nonce) = json.get("n").and_then(JsonValue::as_str) {
            let bytes = URL_SAFE_NO_PAD.decode(nonce).map_err(D::Error::custom)?;
            let nonce = Nonce::try_from(bytes.as_slice()).map_err(D::Error::custom)?;
            json["n"] = JsonValue::String(nonce.to_string());
        }
        let value: Value = serde_json::from_value(json).map_err(D::Error::custom)?;
        if !value.is_valid() {
            return Err(D::Error::custom("invalid DHT value"));
        }
        Ok(Self(value))
    }
}

// Java uses a signed long for the fingerprint. Translate its decimal representation at the
// gateway boundary, preserving the same 64 bits in the signed record.
pub(crate) struct WirePeer(pub(crate) PeerInfo);

impl<'de> Deserialize<'de> for WirePeer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let mut json = incoming(deserializer)?;
        if let Some(fingerprint) = json.get("f").and_then(JsonValue::as_i64) {
            json["f"] = JsonValue::from(fingerprint as u64);
        }
        serde_json::from_value(json)
            .map(Self)
            .map_err(D::Error::custom)
    }
}

pub(crate) fn value_json(value: &Value) -> Result<JsonValue> {
    let mut json = outgoing(value, value.sequence_number())?;
    if let Some(nonce) = value.nonce() {
        json["n"] = JsonValue::String(URL_SAFE_NO_PAD.encode(nonce.as_bytes()));
    }
    Ok(json)
}

pub(crate) fn peer_json(peer: &PeerInfo) -> Result<JsonValue> {
    let mut json = outgoing(peer, peer.sequence_number())?;
    if peer.fingerprint() != 0 {
        json["f"] = JsonValue::from(peer.fingerprint() as i64);
    }
    Ok(json)
}

// The DHT types' human-readable serde format uses string sequences and hex
// nonces. The Web Gateway uses JSON numbers and Base64URL bytes.
fn incoming<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<JsonValue, D::Error> {
    let mut json = JsonValue::deserialize(deserializer)?;
    if let Some(seq) = json.get_mut("seq")
        && let Some(number) = seq.as_i64()
    {
        *seq = JsonValue::String(number.to_string());
    }
    Ok(json)
}

fn outgoing(record: &impl Serialize, seq: i32) -> Result<JsonValue> {
    let mut json = serde_json::to_value(record)?;
    let fields = json
        .as_object_mut()
        .expect("the DHT record serializes as a map");
    fields.retain(|_, field| !field.is_null());
    if seq == 0 {
        fields.remove("seq");
    } else {
        fields.insert("seq".to_owned(), JsonValue::from(seq));
    }
    Ok(json)
}
