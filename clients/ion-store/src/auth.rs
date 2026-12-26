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
    collections::BTreeMap,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_cbor::Value as Cbor;

use boson_api::{signature::KeyPair, Id};

use crate::{Error, Result};

const TOKEN_LIFETIME_SECS: i64 = 600;
const TOKEN_BACKDATE_SECS: i64 = 60;
const REFRESH_MARGIN_SECS: i64 = 60;

struct TokenCache {
    token: Option<String>,
    expires_at: i64,
    clock_offset: i64,
}

pub(crate) struct TokenSource {
    device_key: KeyPair,
    user_id: Id,
    service_peer_id: Id,
    cache: Mutex<TokenCache>,
}

impl TokenSource {
    pub(crate) fn new(device_key: KeyPair, user_id: Id, service_peer_id: Id) -> Self {
        Self {
            device_key,
            user_id,
            service_peer_id,
            cache: Mutex::new(TokenCache {
                token: None,
                expires_at: 0,
                clock_offset: 0,
            }),
        }
    }

    pub(crate) fn token(&self) -> Result<String> {
        let now = unix_seconds()?;
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| Error::invalid_state("Ion Store token cache lock poisoned"))?;
        if let Some(token) = cache.token.as_ref() {
            if now < cache.expires_at - REFRESH_MARGIN_SECS {
                return Ok(token.clone());
            }
        }

        let service_now = now + cache.clock_offset;
        let iat = service_now - TOKEN_BACKDATE_SECS;
        let exp = service_now + TOKEN_LIFETIME_SECS;
        let token = self.build_token(iat, exp)?;
        cache.token = Some(token.clone());
        cache.expires_at = now + TOKEN_LIFETIME_SECS;
        Ok(token)
    }

    pub(crate) fn rejected(&self, token: &str) -> bool {
        let Ok(mut cache) = self.cache.lock() else {
            return false;
        };
        if cache.token.as_deref() == Some(token) {
            cache.token = None;
            true
        } else {
            false
        }
    }

    fn build_token(&self, iat: i64, exp: i64) -> Result<String> {
        let issuer = Id::from(self.device_key.public_key());
        let protected = serde_cbor::to_vec(&BTreeMap::from([(1i64, Cbor::Integer(-8))]))?;
        let claims = BTreeMap::from([
            (1i64, Cbor::Bytes(issuer.as_bytes().to_vec())),
            (2i64, Cbor::Bytes(self.user_id.as_bytes().to_vec())),
            (3i64, Cbor::Bytes(self.service_peer_id.as_bytes().to_vec())),
            (4i64, Cbor::Integer(exp as i128)),
            (5i64, Cbor::Integer(iat as i128)),
            (6i64, Cbor::Integer(iat as i128)),
            (9i64, Cbor::Text("api:client".to_owned())),
            (12i64, Cbor::Bytes(issuer.as_bytes().to_vec())),
        ]);
        let payload = serde_cbor::to_vec(&claims)?;
        let signing_data = serde_cbor::to_vec(&Cbor::Array(vec![
            Cbor::Text("Signature1".to_owned()),
            Cbor::Bytes(protected.clone()),
            Cbor::Bytes(Vec::new()),
            Cbor::Bytes(payload.clone()),
        ]))?;
        let signature = self.device_key.private_key().sign(&signing_data)?.to_vec();

        let mut token = vec![0xd2];
        token.extend(serde_cbor::to_vec(&Cbor::Array(vec![
            Cbor::Bytes(protected),
            Cbor::Map(BTreeMap::new()),
            Cbor::Bytes(payload),
            Cbor::Bytes(signature),
        ]))?);
        Ok(URL_SAFE_NO_PAD.encode(token))
    }
}

fn unix_seconds() -> Result<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .map_err(|error| Error::invalid_state(format!("System clock error: {error}")))
}
