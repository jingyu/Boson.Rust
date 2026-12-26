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

use super::lookup_rsp::{Data, LookupResponse};
use crate::{Error, Result};
use boson_api::{cryptobox::Nonce, utils, Id, NodeInfo, Value};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Serialize, Deserialize)]
#[serde(into = "FindValueResponseRaw", try_from = "FindValueResponseRaw")]
pub(crate) struct FindValueResponse {
    data: Data,
    value: Option<Value>,
}

impl FindValueResponse {
    pub(crate) fn with_nodes(nodes4: Option<Vec<NodeInfo>>, nodes6: Option<Vec<NodeInfo>>) -> Self {
        Self {
            data: Data::new(nodes4, nodes6, 0),
            value: None,
        }
    }

    pub(crate) fn with_value(value: Value) -> Self {
        Self {
            data: Data::new(None, None, 0),
            value: Some(value),
        }
    }

    pub(crate) fn value(&self) -> Option<&Value> {
        self.value.as_ref()
    }
}

impl LookupResponse for FindValueResponse {
    fn data(&self) -> &Data {
        &self.data
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FindValueResponseRaw {
    #[serde(
        rename = "n4",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    nodes4: Option<Vec<NodeInfo>>,

    #[serde(
        rename = "n6",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    nodes6: Option<Vec<NodeInfo>>,

    #[serde(
        rename = "tok",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    token: i32,

    #[serde(
        rename = "k",
        default,
        with = "utils::id_opt"
    )]
    pk: Option<Id>,

    #[serde(
        rename = "rec",
        default,
        with = "utils::id_opt",
    )]
    rec: Option<Id>,

    #[serde(
        rename = "n",
        default,
        with = "utils::bytes_opt",
    )]
    nonce: Option<Vec<u8>>,

    #[serde(
        rename = "seq",
        default,
        skip_serializing_if = "utils::is_default"
    )]
    seq: i32,

    #[serde(
        rename = "sig",
        default,
        with = "utils::bytes_opt",
    )]
    sig: Option<Vec<u8>>,

    #[serde(
        rename = "v",
        default,
        with = "utils::bytes_opt",
    )]
    value: Option<Vec<u8>>,
}

impl Into<FindValueResponseRaw> for FindValueResponse {
    fn into(self) -> FindValueResponseRaw {
        FindValueResponseRaw {
            nodes4: self.nodes4().map(|v| v.to_vec()),
            nodes6: self.nodes6().map(|v| v.to_vec()),
            token: self.token(),
            pk: self.value.as_ref().and_then(|v| v.public_key().cloned()),
            rec: self.value.as_ref().and_then(|v| v.recipient().cloned()),
            nonce: self
                .value
                .as_ref()
                .and_then(|v| v.nonce().map(|n| n.as_ref().to_vec())),
            seq: self
                .value
                .as_ref()
                .map(|v| v.sequence_number())
                .unwrap_or(-1),
            sig: self
                .value
                .as_ref()
                .and_then(|v| v.signature().map(|s| s.to_vec())),
            value: self.value.as_ref().map(|v| v.data().to_vec()),
        }
    }
}

impl TryFrom<FindValueResponseRaw> for FindValueResponse {
    type Error = Error;
    fn try_from(s: FindValueResponseRaw) -> Result<Self> {
        if s.value.is_none() && s.nodes4.is_none() && s.nodes6.is_none() {
            return Err(Error::protocol(
                "either \"n4\", \"n6\" or \"v\" must be present",
            ));
        }

        if (s.nodes4.is_some() || s.nodes6.is_some()) && s.value.is_some() {
            return Err(Error::protocol(
                "\"v\" cannot be combined with \"n4\" or \"n6\"",
            ));
        }

        if let Some(data) = s.value {
            if data.is_empty() {
                return Err(Error::protocol("data field \"v\" cannot be empty"));
            }
            let expected_seq = s.seq;
            if expected_seq < -1 {
                return Err(Error::protocol(
                    "sequence number must be larger than or equal to -1",
                ));
            }
            let nonce = s
                .nonce
                .map(|v| {
                    Nonce::try_from(v.as_slice())
                        .map_err(|_| Error::protocol("invalid nonce length"))
                })
                .transpose()?;

            let value = Value::packed(s.pk, s.rec, nonce, s.sig, data, expected_seq);
            if !value.is_valid() {
                return Err(Error::protocol("invalid value"));
            }

            Ok(Self::with_value(value))
        } else {
            Ok(Self::with_nodes(s.nodes4, s.nodes6))
        }
    }
}

impl fmt::Display for FindValueResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let json = serde_json::to_value(&self).map_err(|_| fmt::Error)?;
        write!(f, "{}", json)
    }
}

#[cfg(test)]
#[path = "unitests/test_find_value_rsp.rs"]
mod test_find_value_rsp;
