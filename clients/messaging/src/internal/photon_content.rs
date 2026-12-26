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
    hash::Hash,
};

use log::warn;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_cbor::Value;

use crate::{
    content_disposition::ContentDisposition,
    content_type::{self, ContentType},
    Error,
    MessageContentHandler,
    Result,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum ContentFormat {
    #[serde(rename = "t")]
    Text,
    #[serde(rename = "b")]
    Binary,
    #[serde(rename = "o")]
    Object,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PhotonContent {
    #[serde(
        rename = "h",
        default,
        skip_serializing_if = "HashMap::is_empty"
    )]
    headers: HashMap<String, Value>,

    #[serde(rename = "f")]
    format: ContentFormat,

    #[serde(rename = "b")]
    body: Value,
}

impl Default for PhotonContent {
    fn default() -> Self {
        Self::empty()
    }
}

impl MessageContentHandler for PhotonContent {
    fn headers<T: DeserializeOwned>(&self) -> HashMap<String, T>
    where
        Self: Sized,
    {
        self.headers_map()
            .into_iter()
            .filter_map(|(key, value)| {
                serde_json::from_value(value)
                    .ok()
                    .map(|value| (key, value))
            })
            .collect()
    }

    fn content_type(&self) -> String {
        self.headers_map()
            .get(content_type::HEADER_NAME)
            .and_then(serde_json::Value::as_str)
            .unwrap_or(ContentType::TextPlain.as_str())
            .to_string()
    }

    fn content_disposition(&self) -> Option<ContentDisposition> {
        let headers = self.headers_map();
        let value = headers.get(ContentDisposition::HEADER_NAME)?;
        let value = value.as_str()?;
        Some(ContentDisposition::parse(value).ok()?)
    }

    fn body<T: DeserializeOwned>(&self) -> Result<T>
    where
        Self: Sized,
    {
        serde_cbor::value::from_value(self.body.clone())
            .map_err(|error| Error::encoding(error.to_string()))
    }

    fn as_text(&self) -> Result<String> {
        match (&self.format, &self.body) {
            (ContentFormat::Text, Value::Text(text)) => Ok(text.clone()),
            (ContentFormat::Binary, Value::Bytes(bytes)) => {
                Ok(String::from_utf8_lossy(bytes).into_owned())
            }
            (ContentFormat::Object, body) => {
                let value: serde_json::Value = serde_cbor::value::from_value(body.clone())
                    .map_err(|error| Error::encoding(error.to_string()))?;
                serde_json::to_string(&value)
                    .map_err(|error| Error::encoding(error.to_string()))
            }
            _ => Err(Error::invalid_input(
                "Message body does not match its format",
            )),
        }
    }

    fn as_binary(&self) -> Result<Vec<u8>> {
        match (&self.format, self.body()) {
            (ContentFormat::Text, Value::Text(text)) => Ok(text.as_bytes().to_vec()),
            (ContentFormat::Binary, Value::Bytes(bytes)) => Ok(bytes.clone()),
            (ContentFormat::Object, body) => serde_cbor::to_vec(body)
                .map_err(|error| Error::encoding(error.to_string())),
            _ => Err(Error::invalid_input(
                "Message body does not match its format",
            )),
        }
    }

    fn as_object<T: DeserializeOwned>(&self) -> Result<T>
    where
        Self: Sized,
    {
        if self.format != ContentFormat::Object {
            return Err(Error::invalid_input(
                "Message content is not an object"));
        }
        serde_cbor::value::from_value(self.body.clone())
            .map_err(|error| Error::encoding(error.to_string()))
    }

    fn as_list<T: DeserializeOwned>(&self) -> Result<Vec<T>>
    where
        Self: Sized,
    {
        self.as_object()
    }

    fn as_map<K, V>(&self) -> Result<HashMap<K, V>>
    where
        Self: Sized,
        K: DeserializeOwned + Hash + Eq,
        V: DeserializeOwned,
    {
        self.as_object()
    }
}

impl PhotonContent {
    pub fn empty() -> Self {
        Self::text(String::new())
    }

    pub(crate) fn new(
        headers: HashMap<String, Value>,
        format: ContentFormat,
        body: Value,
    ) -> Result<Self> {
        let valid = match (&format, &body) {
            (ContentFormat::Text, Value::Text(_)) => true,
            (ContentFormat::Binary, Value::Bytes(_)) => true,
            (ContentFormat::Object, body) => serde_json::to_value(body).is_ok(),
            _ => false,
        };
        if !valid {
            return Err(Error::invalid_input(
                "Message body does not match its format",
            ));
        }
        Ok(Self {headers, format, body})
    }

    pub fn text_with_headers(
        headers: HashMap<String, Value>,
        text: impl Into<String>,
    ) -> Self {
        Self {
            headers,
            format: ContentFormat::Text,
            body: Value::Text(text.into()),
        }
    }

    pub fn text(text: impl Into<String>) -> Self {
        Self::text_with_headers(HashMap::new(), text)
    }

    pub fn binary_with_headers(
        headers: HashMap<String, Value>,
        binary: Vec<u8>,
    ) -> Self {
        Self {
            headers,
            format: ContentFormat::Binary,
            body: Value::Bytes(binary),
        }
    }

    pub fn object_with_headers<T: Serialize>(
        headers: HashMap<String, Value>,
        object: &T,
    ) -> Result<Self> {
        let object = serde_json::to_value(object)
            .map_err(|error| Error::encoding(error.to_string()))?;
        let body = serde_cbor::value::to_value(object)
            .map_err(|error| Error::encoding(error.to_string()))?;
        Self::new(headers, ContentFormat::Object, body)
    }

    pub(crate) fn headers_map(&self) -> HashMap<String, serde_json::Value> {
        self.headers
            .iter()
            .map(|(k,v)| {
                let value = serde_json::to_value(v).unwrap_or_else(|error| {
                    warn!("Failed to convert content header '{k}' to JSON: {error}");
                    serde_json::Value::String(format!("{v:?}"))
                });
                (k.clone(), value)
            })
            .collect()
    }

    pub fn body(&self) -> &Value {
        &self.body
    }

    pub(crate) fn headers_cbor(&self) -> &HashMap<String, Value> {
        &self.headers
    }

    pub(crate) fn format(&self) -> ContentFormat {
        self.format
    }

    pub(crate) fn set_header(&mut self, name: &str, value: impl Into<String>) {
        self.headers
            .insert(name.to_string(), Value::Text(value.into()));
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        let content: Self = serde_cbor::from_slice(data)
            .map_err(|error| Error::encoding(error.to_string()))?;
        Self::new(content.headers, content.format, content.body)
    }

    pub(crate) fn serialize(&self) -> Vec<u8> {
        serde_cbor::to_vec(self).expect("Serializing PhotonContent failed")
    }
}

impl From<PhotonContent> for Box<dyn MessageContentHandler> {
    fn from(content: PhotonContent) -> Self {
        Box::new(content)
    }
}

#[cfg(test)]
#[path = "../unitests/test_content.rs"]
mod test_content;
